// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package group

import (
	"testing"

	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo" // registers the repository table for the test database
	"gitea.dev/models/slithub/erasure"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/grouptree"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestDeletionRows needs the unittest database (BR-ORG-01-028).
func TestDeletionRows(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	defer grouptree.SetPending(nil)
	org := &user_model.User{Name: "s11del", LowerName: "s11del", Type: user_model.UserTypeOrganization}
	require.NoError(t, db.Insert(ctx, org))
	sg := &user_model.User{Name: "s11del-sg", LowerName: "s11del-sg", Type: user_model.UserTypeOrganization}
	require.NoError(t, db.Insert(ctx, sg))
	require.NoError(t, Insert(ctx, &GroupTree{OrgID: sg.ID, ParentID: org.ID, Segment: "sub", Depth: 2}))
	other := &user_model.User{Name: "s11del-other", LowerName: "s11del-other", Type: user_model.UserTypeOrganization}
	require.NoError(t, db.Insert(ctx, other))

	odd := `q'"x`
	mk := func(owner int64, name string, archived bool) *repo_model.Repository {
		r := &repo_model.Repository{OwnerID: owner, Name: name, LowerName: name, IsArchived: archived}
		_, err := db.GetEngine(ctx).Insert(r)
		require.NoError(t, err)
		return r
	}
	open := mk(org.ID, odd, false)
	before := mk(org.ID, "before", true)
	sub := mk(sg.ID, "sub", false)
	moved := mk(sg.ID, "moved", false)
	outside := mk(other.ID, "outside", false)
	isArchived := func(id int64) bool {
		r := &repo_model.Repository{}
		_, err := db.GetEngine(ctx).ID(id).Get(r)
		require.NoError(t, err)
		return r.IsArchived
	}

	subtree := []int64{org.ID, sg.ID}
	ids, err := InsertDeletion(ctx, &GroupDeletion{OrgID: org.ID, DeletedBy: 7, DeletedUnix: 100, DueUnix: 300}, subtree)
	require.NoError(t, err)
	assert.ElementsMatch(t, []int64{open.ID, sub.ID, moved.ID}, ids)
	assert.True(t, isArchived(open.ID))
	assert.True(t, isArchived(sub.ID))
	assert.False(t, isArchived(outside.ID))

	require.NoError(t, Load(ctx))
	assert.True(t, grouptree.IsPendingDeletion(org.ID))
	assert.True(t, grouptree.IsPendingDeletion(sg.ID))
	assert.False(t, grouptree.IsPendingDeletion(other.ID))

	require.NoError(t, db.Insert(ctx, &GroupDeletion{OrgID: other.ID, DeletedBy: 8, DeletedUnix: 100, DueUnix: 200}))
	due, err := DueDeletions(ctx, 300)
	require.NoError(t, err)
	require.Len(t, due, 2)
	assert.Equal(t, other.ID, due[0].OrgID)
	due, err = DueDeletions(ctx, 250)
	require.NoError(t, err)
	assert.Len(t, due, 1)

	// C2 cleaner: only the account's rows, rows and archive marks stay, idempotent
	assert.Contains(t, erasure.CleanerNames(), "slithub_group_deletion")
	n, err := ClearDeleter(ctx, 7)
	require.NoError(t, err)
	assert.EqualValues(t, 1, n)
	d, has, err := GetDeletion(ctx, org.ID)
	require.NoError(t, err)
	require.True(t, has)
	assert.EqualValues(t, 0, d.DeletedBy)
	d, _, _ = GetDeletion(ctx, other.ID)
	assert.EqualValues(t, 8, d.DeletedBy)
	assert.True(t, isArchived(open.ID))
	n, err = ClearDeleter(ctx, 7)
	require.NoError(t, err)
	assert.EqualValues(t, 0, n)

	// moved out of the subtree: stays as it is
	_, err = db.GetEngine(ctx).ID(moved.ID).Cols("owner_id").Update(&repo_model.Repository{OwnerID: other.ID})
	require.NoError(t, err)
	ids, err = DeleteDeletion(ctx, org.ID, subtree)
	require.NoError(t, err)
	assert.ElementsMatch(t, []int64{open.ID, sub.ID}, ids)
	assert.False(t, isArchived(open.ID))
	assert.True(t, isArchived(before.ID))
	assert.True(t, isArchived(moved.ID))
	_, has, err = GetDeletion(ctx, org.ID)
	require.NoError(t, err)
	assert.False(t, has)
	cnt, err := db.GetEngine(ctx).Where("org_id = ?", org.ID).Count(new(GroupDeletionRepo))
	require.NoError(t, err)
	assert.EqualValues(t, 0, cnt)

	rows, total, err := ListDeletions(ctx, db.ListOptions{Page: 1, PageSize: 10})
	require.NoError(t, err)
	assert.EqualValues(t, 1, total)
	assert.Len(t, rows, 1)
	require.NoError(t, DropDeletions(ctx, []int64{other.ID}))
	_, has, _ = GetDeletion(ctx, other.ID)
	assert.False(t, has)
}
