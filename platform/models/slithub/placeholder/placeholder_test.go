// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package placeholder

import (
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/slithub/erasure"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUniqueSource(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	require.NoError(t, db.Insert(ctx, &Placeholder{UserID: 901, TopOrgID: 3, SourceHost: "a.example", SourceUserID: 5}))
	assert.Error(t, db.Insert(ctx, &Placeholder{UserID: 902, TopOrgID: 3, SourceHost: "a.example", SourceUserID: 5}))
	require.NoError(t, db.Insert(ctx, &Placeholder{UserID: 903, TopOrgID: 3, SourceHost: "b.example", SourceUserID: 5}))
}

func TestActiveGuards(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	one, key := int64(1), "3/a.example/7"
	row := func(placeholder *int64, target *string) *Reassignment {
		return &Reassignment{PlaceholderID: 1, TopOrgID: 3, TargetID: 7, State: StatePending, ActivePlaceholder: placeholder, ActiveTarget: target}
	}
	first := row(&one, &key)
	require.NoError(t, db.Insert(ctx, first))
	assert.Error(t, db.Insert(ctx, row(&one, nil)))
	assert.Error(t, db.Insert(ctx, row(nil, &key)))
	// a row that leaves pending writes NULL to both, and a new row succeeds
	first.State, first.ActivePlaceholder, first.ActiveTarget = StateCancelled, nil, nil
	_, err := db.GetEngine(ctx).ID(first.ID).Cols("state", "active_placeholder", "active_target").Update(first)
	require.NoError(t, err)
	n, err := db.GetEngine(ctx).Where("id = ? AND active_placeholder IS NULL AND active_target IS NULL", first.ID).Count(new(Reassignment))
	require.NoError(t, err)
	assert.EqualValues(t, 1, n)
	require.NoError(t, db.Insert(ctx, row(&one, &key)))
	require.NoError(t, db.Insert(ctx, row(nil, nil)))
	require.NoError(t, db.Insert(ctx, row(nil, nil)))
}

func TestCleaners(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	ph := &Placeholder{UserID: 901, TopOrgID: 3, SourceHost: "a.example", SourceUserID: 5}
	require.NoError(t, db.Insert(ctx, ph))
	require.NoError(t, db.Insert(ctx, &Membership{PlaceholderID: ph.ID, RepoID: 1, AccessMode: 1}))
	require.NoError(t, db.Insert(ctx, &Reassignment{PlaceholderID: ph.ID, TopOrgID: 3, TargetID: 7, RequestedBy: 8, State: StateCancelled}))
	require.NoError(t, db.Insert(ctx, &Reassignment{PlaceholderID: 999, TopOrgID: 3, TargetID: 7, RequestedBy: 8, State: StateCancelled}))
	require.NoError(t, db.Insert(ctx, &Reassignment{PlaceholderID: 999, TopOrgID: 3, TargetID: 9, RequestedBy: 8, State: StateCancelled}))

	// RunCleaners needs every slithub table; the two row cleaners of this package are called directly
	for _, name := range []string{"slithub_placeholder", "slithub_placeholder_reassignment", "slithub_placeholder_reassignment.requested_by"} {
		assert.Contains(t, erasure.CleanerNames(), name)
	}
	_, err := deletePlaceholderRows(ctx, 901)
	require.NoError(t, err)
	unittest.AssertCount(t, new(Placeholder), 0)
	unittest.AssertCount(t, new(Membership), 0)
	unittest.AssertCount(t, new(Reassignment), 2)
	_, err = deleteTargetRows(ctx, 7)
	require.NoError(t, err)
	unittest.AssertCount(t, new(Reassignment), 1)
}

func TestMayJoin(t *testing.T) {
	err := MayJoin(&user_model.User{Name: "a-placeholder", Type: user_model.UserTypeRemoteUser})
	require.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.Contains(t, err.Error(), "rule placeholder_no_access")
	assert.NoError(t, MayJoin(&user_model.User{Type: user_model.UserTypeIndividual}))
	assert.NoError(t, MayJoin(&user_model.User{Type: user_model.UserTypeBot}))
	assert.NoError(t, MayJoin(nil))
}
