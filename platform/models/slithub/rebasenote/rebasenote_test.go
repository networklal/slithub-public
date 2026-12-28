// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package rebasenote

import (
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestInsertForIssue(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	require.NoError(t, Insert(t.Context(), &Note{IssueID: 3, RepoID: 1, CommitID: "a", BaseBranch: "main"}))
	require.NoError(t, Insert(t.Context(), &Note{IssueID: 3, RepoID: 1, CommitID: "b", BaseBranch: "dev"}))
	require.NoError(t, Insert(t.Context(), &Note{IssueID: 4, RepoID: 2, CommitID: "c", BaseBranch: "main"}))
	notes, err := ForIssue(t.Context(), 3)
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"a": "main", "b": "dev"}, notes)
}

func TestDeleteRepoRows(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	require.NoError(t, db.Insert(t.Context(), &Note{IssueID: 3, RepoID: 1, CommitID: "a", BaseBranch: "main"}))
	require.NoError(t, db.Insert(t.Context(), &Note{IssueID: 4, RepoID: 2, CommitID: "c", BaseBranch: "main"}))
	require.NoError(t, DeleteRepoRows(t.Context(), 1))
	unittest.AssertNotExistsBean(t, &Note{RepoID: 1})
	unittest.AssertExistsAndLoadBean(t, &Note{RepoID: 2})
}
