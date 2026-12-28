// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package reviewer_test

import (
	"context"
	"testing"

	issues_model "gitea.dev/models/issues"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/services/slithub/reviewer"
	slithub_setting "gitea.dev/services/slithub/setting"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCodeOwnerRequestsSwitch(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	scope, err := slithub_setting.ScopeOfRepo(ctx, repo)
	require.NoError(t, err)
	pr := &issues_model.PullRequest{BaseRepoID: 1}
	owners := map[int64]*user_model.User{2: owner}

	users, _, err := reviewer.CodeOwnerRequests(ctx, pr, owner, nil, owners, nil)
	require.NoError(t, err)
	assert.Len(t, users, 1, "on by default")

	_, err = slithub_setting.Set(ctx, admin, scope, registry.KeyCodeownersAutoRequest, false)
	require.NoError(t, err)
	users, _, err = reviewer.CodeOwnerRequests(ctx, pr, owner, nil, owners, nil)
	require.NoError(t, err)
	assert.Empty(t, users, "off at repository scope")

	_, err = slithub_setting.Set(ctx, admin, scope, registry.KeyCodeownersAutoRequest, true)
	require.NoError(t, err)
	users, _, err = reviewer.CodeOwnerRequests(ctx, pr, owner, nil, owners, nil)
	require.NoError(t, err)
	assert.Len(t, users, 1, "on again")

	// off and locked at the instance scope: a lock above is honoured, an unlocked value is not inherited (A-349)
	inst := slithub_setting.ScopeInstance()
	t.Cleanup(func() {
		_, _ = slithub_setting.Unlock(context.Background(), admin, inst, registry.KeyCodeownersAutoRequest)
		_ = slithub_setting.Unset(context.Background(), admin, inst, registry.KeyCodeownersAutoRequest)
	})
	_, err = slithub_setting.Set(ctx, admin, inst, registry.KeyCodeownersAutoRequest, false)
	require.NoError(t, err)
	_, err = slithub_setting.Lock(ctx, admin, inst, registry.KeyCodeownersAutoRequest)
	require.NoError(t, err)
	users, _, err = reviewer.CodeOwnerRequests(ctx, pr, owner, nil, owners, nil)
	require.NoError(t, err)
	assert.Empty(t, users, "locked off above")
}

func TestCodeOwnerRequestsOrgScope(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	org := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 3})
	pr := &issues_model.PullRequest{BaseRepoID: 3} // repository 3 belongs to organisation 3
	owners := map[int64]*user_model.User{2: owner}
	orgScope := slithub_setting.ScopeOfOrg(org)
	t.Cleanup(func() {
		_, _ = slithub_setting.Unlock(context.Background(), admin, orgScope, registry.KeyCodeownersAutoRequest)
		_ = slithub_setting.Unset(context.Background(), admin, orgScope, registry.KeyCodeownersAutoRequest)
	})

	_, err := slithub_setting.Set(ctx, admin, orgScope, registry.KeyCodeownersAutoRequest, false)
	require.NoError(t, err)
	users, _, err := reviewer.CodeOwnerRequests(ctx, pr, owner, nil, owners, nil)
	require.NoError(t, err)
	assert.Len(t, users, 1, "an unlocked organisation value is not inherited")

	_, err = slithub_setting.Lock(ctx, admin, orgScope, registry.KeyCodeownersAutoRequest)
	require.NoError(t, err)
	users, _, err = reviewer.CodeOwnerRequests(ctx, pr, owner, nil, owners, nil)
	require.NoError(t, err)
	assert.Empty(t, users, "locked off at the organisation")
}

func TestRepoScope(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	for _, id := range []int64{1, 3} { // a user-owned and an organisation-owned repository
		repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: id})
		want, err := slithub_setting.ScopeOfRepo(t.Context(), repo)
		require.NoError(t, err)
		got, err := reviewer.RepoScopeForTest(t.Context(), repo)
		require.NoError(t, err)
		assert.Equal(t, want, got)
	}
}
