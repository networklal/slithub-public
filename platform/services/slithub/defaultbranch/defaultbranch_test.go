// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package defaultbranch

import (
	"errors"
	"strings"
	"testing"

	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/util"
	"gitea.dev/services/slithub/refname"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// one name per alternative of refNamePatternInvalid, in its order, then the other rules
func TestCheckAgreesWithRefname(t *testing.T) {
	for _, name := range []string{
		"a\x01b", "a\x7fb", "a b", `a\b`, "a~1", "a^1", "a:b", "a?b", "a*b", "a[b", "/x", ".x", "a/.b", "x.lock", "x.lock/y",
		"a..b", "a//b", "a@{b", "x/", "x.", "@", "refs/heads/x", strings.Repeat("a", 40), strings.Repeat("A", 40),
		strings.Repeat("a", 39), strings.Repeat("a", 41), "main", "feature/x", "a-b", "@x",
	} {
		got, want := registry.CheckBranchName(name), refname.CheckBranch(name)
		require.Equal(t, want == nil, got == nil, "%q: registry %v, refname %v", name, got, want)
		if want != nil {
			var e *refname.ErrNameRule
			require.ErrorAs(t, want, &e)
			assert.True(t, strings.HasSuffix(got.Error(), e.Rule), "%q: %v / %v", name, got, want)
		}
	}
}

func TestErrEnforced(t *testing.T) {
	err := error(&ErrEnforced{Name: "trunk"})
	assert.Equal(t, `default_branch: rule enforced: new repositories start with "trunk"`, err.Error())
	assert.True(t, errors.Is(err, util.ErrUnprocessableContent))
	assert.True(t, IsErrEnforced(err))
}

func TestFor(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	defer test.MockVariableValue(&setting.Repository.DefaultBranch, "ini")()
	ctx := t.Context()
	user := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	group := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 3})
	other := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 6})
	defer registry.Replace(nil)
	check := func(owner *user_model.User, name string, enforced bool) {
		t.Helper()
		got, locked, err := For(ctx, owner)
		require.NoError(t, err)
		assert.Equal(t, name, got, owner.Name)
		assert.Equal(t, enforced, locked, owner.Name)
	}
	check(user, "ini", false)

	require.NoError(t, SetUserValue(ctx, user, "mine"))
	row := registry.Value{ScopeKind: registry.ScopeOrg, ScopeID: group.ID, Key: registry.KeyRepoDefaultBranch, Value: "theirs"}
	registry.Replace([]registry.Value{row})
	check(user, "mine", false)
	check(group, "theirs", false)
	check(other, "ini", false) // another group never takes this group's row; the subgroup case is lane test 011 #6

	lock := registry.Value{ScopeKind: registry.ScopeInstance, Key: registry.KeyRepoDefaultBranch, Value: "locked", Locked: true}
	registry.Replace([]registry.Value{row, lock})
	check(user, "locked", true)
	check(group, "locked", true)
	assert.ErrorIs(t, SetUserValue(ctx, user, "x2"), util.ErrAlreadyExist)

	registry.Replace(nil)
	assert.ErrorIs(t, SetUserValue(ctx, user, "a b"), util.ErrUnprocessableContent)
	require.NoError(t, SetUserValue(ctx, user, ""))
	check(user, "ini", false)
}
