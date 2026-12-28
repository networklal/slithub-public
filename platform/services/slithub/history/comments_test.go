// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package history // slithub: BR-COLLAB-02-001

import (
	"testing"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	perm_model "gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/slithub/reviewcomment"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCommitCommentsRange(t *testing.T) {
	unittest.PrepareTestEnv(t)
	const sha = "65f1bf27bc3bf70f64657658635e66094edbcb4d" // master of repository 1
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	gitRepo, err := git.OpenRepository(t.Context(), repo)
	require.NoError(t, err)
	defer gitRepo.Close()
	var perm access_model.Permission
	perm.SetUnitsWithDefaultAccessMode([]*repo_model.RepoUnit{{Type: unit.TypePullRequests}}, perm_model.AccessModeRead)

	add := func(line int64) int64 {
		c := &issues_model.Comment{Type: issues_model.CommentTypeCode, PosterID: 2, IssueID: 2, TreePath: "README.md", Line: line, CommitSHA: sha}
		require.NoError(t, db.Insert(t.Context(), c))
		return c.ID
	}
	root, reply, plain := add(4), add(4), add(9)
	require.NoError(t, db.Insert(t.Context(), &reviewcomment.ReviewComment{CommentID: root, RepoID: 1, LineStart: 2}))
	require.NoError(t, db.Insert(t.Context(), &reviewcomment.ReviewComment{CommentID: reply, RepoID: 1, RootID: root}))

	list, total, err := CommitComments(t.Context(), doer, perm, repo, gitRepo, sha, 1, 50)
	require.NoError(t, err)
	require.Equal(t, 3, total)
	got := map[int64][2]int{}
	for _, c := range list {
		got[c.ID] = [2]int{c.StartLine, c.EndLine}
	}
	assert.Equal(t, map[int64][2]int{root: {2, 4}, reply: {2, 4}, plain: {9, 9}}, got)

	page, total, err := CommitDiscussions(t.Context(), doer, perm, repo, gitRepo, sha, 2, 1)
	require.NoError(t, err)
	assert.Equal(t, 2, total)
	require.Len(t, page, 1)
	assert.EqualValues(t, 9, page[0].Line)
	require.Len(t, page[0].Comments, 1)
	assert.Equal(t, plain, page[0].Comments[0].ID)
}
