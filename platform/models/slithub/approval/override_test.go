// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package approval

import (
	"testing"

	"gitea.dev/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMergeOverride(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	require.NoError(t, InsertMergeOverride(ctx, &MergeOverride{IssueID: 9001, RepoID: 1, DoerID: 2, Reasons: "approvals"}))
	require.NoError(t, InsertMergeOverride(ctx, &MergeOverride{IssueID: 9002, RepoID: 2, DoerID: 2, Reasons: "changes_requested"}))

	o, err := GetMergeOverride(ctx, 9001)
	require.NoError(t, err)
	require.NotNil(t, o)
	assert.Equal(t, "approvals", o.Reasons)
	assert.Equal(t, int64(2), o.DoerID)
	assert.NotZero(t, o.CreatedUnix)

	o, err = GetMergeOverride(ctx, 9999)
	require.NoError(t, err)
	assert.Nil(t, o)

	assert.Error(t, InsertMergeOverride(ctx, &MergeOverride{IssueID: 9001, RepoID: 1, DoerID: 3, Reasons: "other"}), "unique issue_id")

	require.NoError(t, DeleteRepoRows(ctx, 1))
	o, _ = GetMergeOverride(ctx, 9001)
	assert.Nil(t, o)
	o, _ = GetMergeOverride(ctx, 9002)
	assert.NotNil(t, o, "another repository keeps its rows")
}
