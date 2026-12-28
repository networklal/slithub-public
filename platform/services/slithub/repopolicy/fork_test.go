// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repopolicy

import (
	"testing"

	repo_model "gitea.dev/models/repo"
	slithub_repovisibility_model "gitea.dev/models/slithub/repovisibility"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/structs"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestForkPrivate(t *testing.T) {
	owner := func(v structs.VisibleType) *user_model.User { return &user_model.User{ID: 1, Visibility: v} }
	org := func(v structs.VisibleType) *user_model.User {
		return &user_model.User{ID: 2, Type: user_model.UserTypeOrganization, Visibility: v}
	}
	user := owner(structs.VisibleTypePublic)
	src := func(private bool, v structs.VisibleType) *repo_model.Repository {
		return &repo_model.Repository{IsPrivate: private, Owner: owner(v)}
	}
	check := func(want bool, base *repo_model.Repository, forkOwner *user_model.User, msg string) {
		t.Helper()
		got, err := ForkPrivate(t.Context(), base, forkOwner)
		require.NoError(t, err, msg)
		assert.Equal(t, want, got, msg)
	}
	// public source
	pub := src(false, structs.VisibleTypePublic)
	check(false, pub, user, "public source into a user")
	check(false, pub, org(structs.VisibleTypeLimited), "public source into a limited organisation")
	check(false, pub, org(structs.VisibleTypePublic), "public source into a public organisation")
	// private source
	priv := src(true, structs.VisibleTypePublic)
	for _, o := range []*user_model.User{user, org(structs.VisibleTypeLimited), org(structs.VisibleTypePublic), org(structs.VisibleTypePrivate)} {
		check(true, priv, o, "private source")
	}
	// internal source: a non-private repository of a limited owner (RF-1)
	internal := src(false, structs.VisibleTypeLimited)
	check(true, internal, user, "internal source into a user")
	check(true, internal, org(structs.VisibleTypePublic), "internal source into a public organisation")
	check(false, internal, org(structs.VisibleTypeLimited), "internal source into a limited organisation")
	check(true, internal, org(structs.VisibleTypePrivate), "internal source into a private organisation") // slithub: BR-REPO-01-029
	// a source owned by a private-visibility owner
	check(true, src(false, structs.VisibleTypePrivate), org(structs.VisibleTypePrivate), "source of a private owner")
}

// a source set to internal gives a private fork in a personal namespace; a public source forked into a private // slithub: BR-REPO-01-029
// organisation gives a private fork.
func TestForkPrivateInternalRow(t *testing.T) { // slithub: BR-REPO-01-029
	require.NoError(t, unittest.PrepareTestDatabase())
	require.NoError(t, slithub_repovisibility_model.SetInternal(t.Context(), 1, true))
	defer func() { require.NoError(t, slithub_repovisibility_model.SetInternal(t.Context(), 1, false)) }()
	pub := &user_model.User{ID: 2, Visibility: structs.VisibleTypePublic}
	org := func(v structs.VisibleType) *user_model.User {
		return &user_model.User{ID: 3, Type: user_model.UserTypeOrganization, Visibility: v}
	}
	for _, c := range []struct {
		repoID    int64
		forkOwner *user_model.User
		want      bool
	}{
		{1, pub, true},
		{1, org(structs.VisibleTypeLimited), false},
		{4, pub, false},
		{4, org(structs.VisibleTypePrivate), true},
	} {
		got, err := ForkPrivate(t.Context(), &repo_model.Repository{ID: c.repoID, Owner: pub}, c.forkOwner)
		require.NoError(t, err)
		assert.Equal(t, c.want, got, "%d %+v", c.repoID, c.forkOwner.Visibility)
	}
}
