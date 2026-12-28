// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package setting

import (
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testLinks = "Wiki https://wiki.example.com/"

func TestCompanyLinksWrite(t *testing.T) { // slithub: BR-PLANS-01-014
	prepare(t)
	admin, owner, member, other := user(t, 1), user(t, 2), user(t, 4), user(t, 8)
	repoOwner, repoAdmin := user(t, 5), user(t, 10)
	org := ScopeOfOrg(user(t, 3))
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 4}) // public, owned by user 5, with running task 47
	require.NoError(t, db.Insert(t.Context(), &repo_model.Collaboration{RepoID: repo.ID, UserID: repoAdmin.ID, Mode: perm.AccessModeAdmin}))
	require.NoError(t, db.Insert(t.Context(), &access_model.Access{RepoID: repo.ID, UserID: repoAdmin.ID, Mode: perm.AccessModeAdmin}))
	rs, err := ScopeOfRepo(t.Context(), repo)
	require.NoError(t, err)

	for _, c := range []struct {
		name string
		doer *user_model.User
		s    registry.Scope
	}{
		{"group owner at instance", owner, ScopeInstance()},
		{"group member at group", member, org},
		{"stranger at repository", other, rs},
		{"job token at repository", user_model.NewActionsUserWithTaskID(47), rs},
	} {
		err := SetManyAs(t.Context(), c.doer, c.s, map[string]any{registry.KeyLinksCompany: testLinks}, nil)
		assert.ErrorIs(t, err, util.ErrPermissionDenied, c.name)
	}
	assert.Empty(t, events(t, ActionSet))

	for _, c := range []struct {
		doer *user_model.User
		s    registry.Scope
	}{{admin, ScopeInstance()}, {owner, org}, {repoOwner, rs}} {
		require.NoError(t, SetManyAs(t.Context(), c.doer, c.s, map[string]any{registry.KeyLinksCompany: testLinks}, nil))
	}
	assert.Len(t, events(t, ActionSet), 3)
	// a repository administrator who does not own the repository
	require.NoError(t, SetManyAs(t.Context(), repoAdmin, rs, nil, []string{registry.KeyLinksCompany}))
	assert.Len(t, events(t, ActionUnset), 1)
	err = SetManyAs(t.Context(), admin, ScopeInstance(), map[string]any{registry.KeyLinksCompany: "Evil javascript:alert(1)"}, nil)
	assert.ErrorIs(t, err, util.ErrUnprocessableContent)
	assert.Len(t, events(t, ActionSet), 3)
}

func TestListLeavesCompanyLinksOut(t *testing.T) { // slithub: BR-PLANS-01-014
	prepare(t)
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 4})
	rs, err := ScopeOfRepo(t.Context(), repo)
	require.NoError(t, err)
	require.NoError(t, SetManyAs(t.Context(), user(t, 5), rs, map[string]any{registry.KeyLinksCompany: testLinks}, nil))

	value := func(doer *user_model.User) (any, bool) {
		list, err := List(t.Context(), doer, registry.Scope{}, repo)
		require.NoError(t, err)
		for _, e := range list {
			if e.Name == registry.KeyLinksCompany {
				return e.Value, true
			}
		}
		assert.Len(t, list, len(registry.Entries())-1)
		return nil, false
	}
	for _, doer := range []*user_model.User{nil, user_model.NewActionsUserWithTaskID(47)} {
		_, has := value(doer)
		assert.False(t, has)
	}
	got, has := value(user(t, 2))
	assert.True(t, has)
	assert.Equal(t, testLinks, got)
}
