// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package snippet

import (
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/structs"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func person(id int64) *user_model.User {
	return &user_model.User{ID: id, IsActive: true, Type: user_model.UserTypeIndividual}
}

func TestCanRead(t *testing.T) {
	owner := person(1)
	restricted := person(2)
	restricted.IsRestricted = true
	inactive := person(3)
	inactive.IsActive = false
	bot := person(4)
	bot.Type = user_model.UserTypeBot
	admin := person(5)
	admin.IsAdmin = true
	blocked := person(6)
	blocked.ProhibitLogin = true
	hidden, limited := person(1), person(1)
	hidden.Visibility, limited.Visibility = structs.VisibleTypePrivate, structs.VisibleTypeLimited
	viewers := []struct {
		name   string
		viewer *user_model.User
		others bool // reads the unlisted and internal snippets of another user
	}{
		{"employee", person(7), true},
		{"administrator", admin, true},
		{"restricted", restricted, false},
		{"inactive", inactive, false},
		{"blocked", blocked, false},
		{"bot", bot, false},
		{"actions", user_model.NewActionsUser(), false},
		{"anonymous", nil, false},
	}
	for _, level := range Levels {
		s := &Snippet{OwnerID: 1, Visibility: level}
		assert.True(t, CanRead(t.Context(), s, owner, owner), "owner %s", level)
		for _, v := range viewers {
			assert.Equal(t, v.others && level != Private, CanRead(t.Context(), s, owner, v.viewer), "%s %s", v.name, level)
		}
		assert.False(t, CanRead(t.Context(), s, hidden, person(7)), "private owner %s", level)
		assert.Equal(t, level != Private, CanRead(t.Context(), s, limited, person(7)), "limited owner %s", level)
	}
}

func insert(t *testing.T, owner int64, level string) *Snippet {
	s := &Snippet{OwnerID: owner, Title: "t", Description: "d", Visibility: level}
	require.NoError(t, Insert(t.Context(), s))
	return s
}

// discoverable makes a snippet of every level for user 2, user 8 (private profile) and user 4 (restricted).
func discoverable(t *testing.T) (all []*Snippet, load func(int64) *user_model.User) {
	require.NoError(t, unittest.PrepareTestDatabase())
	_, err := db.GetEngine(t.Context()).Where("1=1").Delete(new(Snippet))
	require.NoError(t, err)
	_, err = db.GetEngine(t.Context()).ID(8).Cols("visibility").Update(&user_model.User{Visibility: structs.VisibleTypePrivate})
	require.NoError(t, err)
	_, err = db.GetEngine(t.Context()).ID(4).Cols("is_restricted").Update(&user_model.User{IsRestricted: true})
	require.NoError(t, err)
	for _, owner := range []int64{2, 8, 4} {
		for _, level := range Levels {
			all = append(all, insert(t, owner, level))
		}
	}
	return all, func(id int64) *user_model.User { return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: id}) }
}

func listed(t *testing.T, viewer *user_model.User) (owners []int64) {
	list, total, err := ListDiscoverable(t.Context(), viewer, 1, 100)
	require.NoError(t, err)
	assert.EqualValues(t, len(list), total)
	for _, s := range list {
		assert.Equal(t, Internal, s.Visibility)
		assert.Empty(t, s.Description, "the list does not load descriptions")
		owners = append(owners, s.OwnerID)
	}
	return owners
}

func TestListDiscoverable(t *testing.T) {
	_, load := discoverable(t)
	assert.Equal(t, []int64{4, 2}, listed(t, load(5)), "newest first, no owner with a private profile")
	assert.Equal(t, []int64{4}, listed(t, load(4)), "a restricted viewer sees only their own")
	assert.Equal(t, []int64{4, 8, 2}, listed(t, load(8)), "a private owner sees their own")
	assert.Empty(t, listed(t, nil))
}

func TestDiscoverableAgreesWithCanRead(t *testing.T) {
	all, load := discoverable(t)
	bot := load(5)
	bot.Type = user_model.UserTypeBot
	for _, viewer := range []*user_model.User{load(5), load(4), load(8), bot, nil} {
		list, _, err := ListDiscoverable(t.Context(), viewer, 1, 100)
		require.NoError(t, err)
		ids := map[int64]bool{}
		for _, s := range list {
			ids[s.ID] = true
		}
		for _, s := range all {
			want := s.Visibility == Internal && CanRead(t.Context(), s, load(s.OwnerID), viewer)
			assert.Equal(t, want, ids[s.ID], "snippet of %d, level %s, viewer %v", s.OwnerID, s.Visibility, viewer)
		}
	}
}

func TestSlug(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	seen := map[string]bool{}
	for range 1000 {
		s := insert(t, 2, Private)
		require.True(t, ValidSlug(s.Slug), s.Slug)
		require.False(t, seen[s.Slug])
		seen[s.Slug] = true
	}
	_, err := GetBySlug(t.Context(), "1")
	assert.ErrorIs(t, err, util.ErrNotExist)
}

// A write on a level or a mark read before another change is refused and changes nothing (RS-30).
func TestUpdateVisibilityStale(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	s := &Snippet{OwnerID: 2, Title: "t", Visibility: Private, WasListed: true}
	require.NoError(t, Insert(t.Context(), s))
	stale := *s
	stale.Visibility, stale.WasListed = Unlisted, false
	ok, err := UpdateVisibility(t.Context(), &stale, Private, false)
	require.NoError(t, err)
	assert.False(t, ok)
	got, err := GetByID(t.Context(), s.ID)
	require.NoError(t, err)
	assert.Equal(t, Private, got.Visibility)
	assert.True(t, got.WasListed)
}
