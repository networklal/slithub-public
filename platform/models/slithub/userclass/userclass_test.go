// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package userclass

import (
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func listSources(t *testing.T, v string) {
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyUserclassExternalSources, Value: v}})
	t.Cleanup(func() { registry.Replace(nil) })
}

func noRows(t *testing.T) {
	_, err := db.GetEngine(t.Context()).Where("1 = 1").Delete(new(UserClass))
	require.NoError(t, err)
}

func addSource(t *testing.T, id int64, name string) {
	_, err := db.GetEngine(t.Context()).Table("login_source").Insert(map[string]any{
		"id": id, "type": 6, "name": name, "is_active": true, "is_sync_enabled": false, "cfg": "{}", "created_unix": 0, "updated_unix": 0,
	})
	require.NoError(t, err)
}

func TestEffective(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	noRows(t)
	ctx := t.Context()
	addSource(t, 901, "dex")
	addSource(t, 902, "other")

	bySource := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	bySource.LoginSource = 901
	byLink := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
	require.NoError(t, db.Insert(ctx, &user_model.ExternalLoginUser{ExternalID: "x5", UserID: 5, LoginSourceID: 901}))
	unlisted := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 8})
	unlisted.LoginSource = 902

	// empty list: u itself, no query
	assert.Same(t, bySource, Effective(ctx, bySource))

	listSources(t, " dex ,unknown")
	got := Effective(ctx, bySource)
	assert.NotSame(t, bySource, got)
	assert.True(t, got.IsRestricted)
	assert.False(t, bySource.IsRestricted, "the original is not changed")
	assert.True(t, Effective(ctx, byLink).IsRestricted)
	assert.Same(t, unlisted, Effective(ctx, unlisted))

	restricted := *byLink
	restricted.IsRestricted = true
	assert.Same(t, &restricted, Effective(ctx, &restricted))

	require.NoError(t, SetAuditorRow(ctx, 4, true))
	assert.Same(t, bySource, Effective(ctx, bySource), "an auditor row beats the list")
	class, listed, err := Class(ctx, bySource)
	require.NoError(t, err)
	assert.Equal(t, ClassAuditor, class)
	assert.False(t, listed)
	class, listed, err = Class(ctx, byLink)
	require.NoError(t, err)
	assert.Equal(t, ClassExternal, class)
	assert.True(t, listed)
	class, _, err = Class(ctx, unlisted)
	require.NoError(t, err)
	assert.Equal(t, ClassInternal, class)
}

func TestAuditorMayRead(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	noRows(t)
	ctx := t.Context()
	u := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	assert.False(t, AuditorMayRead(ctx, u))
	require.NoError(t, SetAuditorRow(ctx, 4, true))
	assert.True(t, AuditorMayRead(ctx, u))
	assert.False(t, AuditorMayRead(WithoutAuditorRead(ctx), u))
	assert.False(t, AuditorMayRead(ctx, nil))

	admin := *u
	admin.IsAdmin = true
	assert.False(t, AuditorMayRead(ctx, &admin))
	restricted := *u
	restricted.IsRestricted = true
	assert.False(t, AuditorMayRead(ctx, &restricted))

	n, err := DeleteRow(ctx, 4)
	require.NoError(t, err)
	assert.EqualValues(t, 1, n)
	assert.False(t, AuditorMayRead(ctx, u))
}

// TestEffectiveKeepsAdministrator (X11-11): an administrator signing in through a listed source is never narrowed.
func TestEffectiveKeepsAdministrator(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	noRows(t)
	ctx := t.Context()
	addSource(t, 903, "dexadmin")
	require.NoError(t, db.Insert(ctx, &user_model.ExternalLoginUser{ExternalID: "x1", UserID: 1, LoginSourceID: 903}))
	require.NoError(t, db.Insert(ctx, &user_model.ExternalLoginUser{ExternalID: "x5", UserID: 5, LoginSourceID: 903}))
	listSources(t, "dexadmin")
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	require.True(t, admin.IsAdmin)
	got := Effective(ctx, admin)
	assert.Same(t, admin, got)
	assert.False(t, got.IsRestricted)
	plain := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
	assert.True(t, Effective(ctx, plain).IsRestricted, "a non-administrator linked user is narrowed")
}
