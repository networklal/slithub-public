// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repository

import (
	"fmt"
	"testing"

	activities_model "gitea.dev/models/activities"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/structs"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fixtures: user2 and user5 are public users, limited_org (22) and limited_org36 (36) are limited organisations
// (their non-private repositories are internal, RF-1), org3 is a public organisation.
const (
	limitedOrg  = 22
	limitedOrg2 = 36
	publicOrg   = 3
)

func newRepo(t *testing.T, ownerID int64, name string, private bool, fork *repo_model.Repository) *repo_model.Repository {
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: ownerID})
	r := &repo_model.Repository{OwnerID: ownerID, OwnerName: owner.Name, Name: name, LowerName: name, IsPrivate: private, DefaultBranch: "main"}
	if fork != nil {
		r.IsFork, r.ForkID = true, fork.ID
	}
	require.NoError(t, db.Insert(t.Context(), r))
	require.NoError(t, db.Insert(t.Context(), &activities_model.Action{UserID: ownerID, ActUserID: ownerID, RepoID: r.ID, OpType: activities_model.ActionCreateRepo}))
	return r
}

func isPrivate(t *testing.T, r *repo_model.Repository) bool {
	return unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: r.ID}).IsPrivate
}

func actionPrivate(t *testing.T, r *repo_model.Repository) bool {
	a := &activities_model.Action{}
	has, err := db.GetEngine(t.Context()).Where("repo_id = ?", r.ID).Get(a)
	require.NoError(t, err)
	require.True(t, has)
	return a.IsPrivate
}

func TestRepairForkVisibility(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	src := newRepo(t, limitedOrg, "rf-src", false, nil)            // internal
	personal := newRepo(t, 2, "rf-personal", false, src)           // exposes more than its source
	internal := newRepo(t, limitedOrg2, "rf-internal", false, src) // internal fork in a limited organisation
	deep := newRepo(t, 5, "rf-deep", false, internal)              // personal fork of the internal fork
	pubSrc := newRepo(t, publicOrg, "rf-pub", false, nil)
	pubFork := newRepo(t, 5, "rf-pubfork", false, pubSrc) // a public fork of a public source stays public
	require.NoError(t, db.Insert(ctx, &repo_model.Star{UID: 4, RepoID: personal.ID}))
	assert.False(t, actionPrivate(t, personal))

	require.NoError(t, RepairForkVisibility(ctx))
	assert.True(t, isPrivate(t, personal))
	assert.True(t, actionPrivate(t, personal), "action rows follow")
	n, err := db.GetEngine(ctx).Where("repo_id = ?", personal.ID).Count(new(repo_model.Star))
	require.NoError(t, err)
	assert.Zero(t, n, "stars are cleared")
	assert.False(t, isPrivate(t, internal), "an internal fork in a limited organisation stays non-private")
	assert.True(t, isPrivate(t, deep), "a personal fork of that fork becomes private")
	assert.False(t, isPrivate(t, pubFork))
	assert.False(t, isPrivate(t, src), "a source is never touched")

	// a rerun changes nothing
	before := fmt.Sprint(isPrivate(t, personal), isPrivate(t, internal), isPrivate(t, deep), isPrivate(t, pubFork))
	require.NoError(t, RepairForkVisibility(ctx))
	assert.Equal(t, before, fmt.Sprint(isPrivate(t, personal), isPrivate(t, internal), isPrivate(t, deep), isPrivate(t, pubFork)))

	// a fork whose base is gone is logged and skipped, and the repair still ends without an error
	orphan := newRepo(t, 2, "rf-orphan", false, nil)
	orphan.IsFork, orphan.ForkID = true, 987654
	_, err = db.GetEngine(ctx).ID(orphan.ID).Cols("is_fork", "fork_id").Update(orphan)
	require.NoError(t, err)
	require.NoError(t, RepairForkVisibility(ctx))
	assert.False(t, isPrivate(t, orphan))
}

// TestEnforceOnTransfer runs the step transferOwnership ends with (D12 e) after the owner moved.
func TestEnforceOnTransfer(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	move := func(r *repo_model.Repository, ownerID int64) *repo_model.Repository {
		_, err := db.GetEngine(ctx).ID(r.ID).Cols("owner_id").Update(&repo_model.Repository{OwnerID: ownerID})
		require.NoError(t, err)
		return unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: r.ID})
	}

	// an internal fork moved from a limited organisation to a user becomes private
	src := newRepo(t, limitedOrg, "tr-src", false, nil)
	fork := newRepo(t, limitedOrg2, "tr-fork", false, src)
	require.NoError(t, EnforceForkVisibility(ctx, move(fork, 2)))
	assert.True(t, isPrivate(t, fork))

	// a source moved into a limited organisation makes its personal forks private, and their forks
	pub := newRepo(t, 2, "tr-pub", false, nil)
	f1 := newRepo(t, 5, "tr-f1", false, pub)
	f2 := newRepo(t, 4, "tr-f2", false, f1)
	require.NoError(t, EnforceForkVisibility(ctx, move(pub, limitedOrg)))
	assert.True(t, isPrivate(t, f1))
	assert.True(t, isPrivate(t, f2))
	assert.False(t, isPrivate(t, pub))
}

func TestEnforceOwnerForks(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	src := newRepo(t, publicOrg, "ow-src", false, nil)
	fork := newRepo(t, 5, "ow-fork", false, src)
	other := newRepo(t, 2, "ow-other", false, nil)
	otherFork := newRepo(t, 4, "ow-otherfork", false, other)

	require.NoError(t, EnforceOwnerForks(ctx, publicOrg))
	assert.False(t, isPrivate(t, fork), "a public source keeps public forks")

	// the organisation becomes limited: its public repositories are internal now
	_, err := db.GetEngine(ctx).ID(publicOrg).Cols("visibility").Update(&user_model.User{Visibility: structs.VisibleTypeLimited})
	require.NoError(t, err)
	require.NoError(t, EnforceOwnerForks(ctx, publicOrg))
	assert.True(t, isPrivate(t, fork))
	assert.False(t, isPrivate(t, otherFork), "another owner's forks are not touched")

	// a user made limited does the same for the forks of their own repositories
	_, err = db.GetEngine(ctx).ID(2).Cols("visibility").Update(&user_model.User{Visibility: structs.VisibleTypeLimited})
	require.NoError(t, err)
	require.NoError(t, EnforceOwnerForks(ctx, 2))
	assert.True(t, isPrivate(t, otherFork))
}
