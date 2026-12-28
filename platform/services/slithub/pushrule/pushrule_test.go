// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package pushrule

import (
	"testing"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	"gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	slithub_setting_model "gitea.dev/models/slithub/setting"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/util"
	slithub_setting "gitea.dev/services/slithub/setting"
	slithub_repovisibility_model "gitea.dev/models/slithub/repovisibility"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func prepare(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor), new(slithub_setting_model.Setting)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	require.NoError(t, slithub_setting_model.Load(t.Context()))
	t.Cleanup(func() { registry.Replace(nil) })
}

func loadUser(t *testing.T, id int64) *user_model.User {
	return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: id})
}

func loadRepo(t *testing.T, id int64) *repo_model.Repository {
	return unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: id})
}

func scopeOf(t *testing.T, repo *repo_model.Repository) registry.Scope {
	s, err := slithub_setting.ScopeOfRepo(t.Context(), repo)
	require.NoError(t, err)
	return s
}

func repoRows(t *testing.T, repoID int64) int64 {
	n, err := db.GetEngine(t.Context()).Where("scope_kind = ? AND scope_id = ?", "repo", repoID).Count(new(slithub_setting_model.Setting))
	require.NoError(t, err)
	return n
}

func TestRulesRepo(t *testing.T) {
	prepare(t)
	ctx := t.Context()

	// public root: own rules
	fork := loadRepo(t, 11) // fork of public user12/repo10
	src, managed, err := RulesRepo(ctx, fork)
	require.NoError(t, err)
	assert.False(t, managed)
	assert.Equal(t, fork.ID, src.ID)

	// private root
	src, managed, err = RulesRepo(ctx, &repo_model.Repository{ID: 9001, IsFork: true, ForkID: 2})
	require.NoError(t, err)
	assert.True(t, managed)
	assert.Equal(t, int64(2), src.ID)

	// missing base
	self := &repo_model.Repository{ID: 9002, IsFork: true, ForkID: 99999}
	src, managed, err = RulesRepo(ctx, self)
	require.NoError(t, err)
	assert.False(t, managed)
	assert.Same(t, self, src)

	// fork of a fork with a private root
	_, err = db.GetEngine(ctx).ID(10).Cols("is_private").Update(&repo_model.Repository{IsPrivate: true})
	require.NoError(t, err)
	src, managed, err = RulesRepo(ctx, &repo_model.Repository{ID: 9003, IsFork: true, ForkID: 11})
	require.NoError(t, err)
	assert.True(t, managed)
	assert.Equal(t, int64(10), src.ID)
}

func TestCopyDefaults(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	admin, owner := loadUser(t, 1), loadUser(t, 2)
	personal, orgRepo, older := loadRepo(t, 1), loadRepo(t, 3), loadRepo(t, 33)

	// empty instance: nothing copied
	require.NoError(t, CopyDefaults(ctx, admin, personal))
	assert.Zero(t, repoRows(t, personal.ID))

	inst := slithub_setting.ScopeInstance()
	require.NoError(t, slithub_setting.SetMany(ctx, admin, inst, map[string]any{
		registry.KeyPushBranchNamePattern: "^main$",
		registry.KeyPushPatternMaxLength:  int64(100),
		registry.KeyPushSecretScanMaxBytes: int64(10),
	}))
	require.NoError(t, CopyDefaults(ctx, owner, personal))
	assert.Equal(t, int64(1), repoRows(t, personal.ID))
	assert.Equal(t, "^main$", registry.Resolve(registry.KeyPushBranchNamePattern, scopeOf(t, personal)).Value)

	// an organisation with any row: only its rows
	_, err := slithub_setting.Set(ctx, owner, slithub_setting.ScopeOfOrg(loadUser(t, 3)), registry.KeyPushCommitMessagePattern, "^T-")
	require.NoError(t, err)
	require.NoError(t, CopyDefaults(ctx, owner, orgRepo))
	s := scopeOf(t, orgRepo)
	assert.Equal(t, "^T-", registry.Resolve(registry.KeyPushCommitMessagePattern, s).Value)
	assert.Equal(t, "", registry.Resolve(registry.KeyPushBranchNamePattern, s).Value)

	// rows set later do not reach an existing repository
	assert.Equal(t, "", registry.Resolve(registry.KeyPushBranchNamePattern, scopeOf(t, older)).Value)

	rules, _, managed, err := Load(ctx, orgRepo)
	require.NoError(t, err)
	assert.False(t, managed)
	assert.Equal(t, "^T-", rules.CommitMessagePattern)
}

func TestGetDeletePermissions(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	owner, outsider, reader, writer := loadUser(t, 2), loadUser(t, 4), loadUser(t, 5), loadUser(t, 8)
	private := loadRepo(t, 2)
	for u, mode := range map[int64]perm.AccessMode{reader.ID: perm.AccessModeRead, writer.ID: perm.AccessModeWrite} {
		require.NoError(t, db.Insert(ctx, &repo_model.Collaboration{RepoID: private.ID, UserID: u, Mode: mode}))
		require.NoError(t, db.Insert(ctx, &access_model.Access{RepoID: private.ID, UserID: u, Mode: mode}))
	}
	_, err := slithub_setting.Set(ctx, owner, scopeOf(t, private), registry.KeyPushCommitMessagePattern, "^TICKET-[0-9]+")
	require.NoError(t, err, "repository administrator of a personal repository may set a Copied entry (D3)")
	_, err = slithub_setting.Set(ctx, owner, scopeOf(t, private), registry.KeyAuditViewWindowDays, float64(3))
	assert.ErrorIs(t, err, util.ErrPermissionDenied)

	_, err = Get(ctx, outsider, private)
	assert.ErrorIs(t, err, util.ErrNotExist)
	assert.ErrorIs(t, Delete(ctx, outsider, private), util.ErrNotExist)
	for _, u := range []*user_model.User{reader, writer} {
		assert.ErrorIs(t, Delete(ctx, u, private), util.ErrPermissionDenied)
		assert.Equal(t, int64(1), repoRows(t, private.ID))
	}

	res, err := Get(ctx, reader, private)
	require.NoError(t, err)
	assert.Equal(t, "^TICKET-[0-9]+", res.Rules.CommitMessagePattern)
	assert.Empty(t, res.ManagedBy)

	require.NoError(t, Delete(ctx, owner, private))
	assert.Zero(t, repoRows(t, private.ID))
}

// TestRulesRepoInternalRoot: a fork of a root set to internal follows the root's rules (hook 18). // slithub: BR-REPO-01-029
func TestRulesRepoInternalRoot(t *testing.T) { // slithub: BR-REPO-01-029
	prepare(t)
	ctx := t.Context()
	fork := loadRepo(t, 11) // fork of public user12/repo10
	_, managed, err := RulesRepo(ctx, fork)
	require.NoError(t, err)
	assert.False(t, managed)
	require.NoError(t, slithub_repovisibility_model.SetInternal(ctx, 10, true))
	defer func() { require.NoError(t, slithub_repovisibility_model.SetInternal(ctx, 10, false)) }()
	src, managed, err := RulesRepo(ctx, fork)
	require.NoError(t, err)
	assert.True(t, managed)
	assert.Equal(t, int64(10), src.ID)
}
