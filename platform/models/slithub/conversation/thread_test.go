// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package conversation_test // slithub: BR-COLLAB-02-001

import (
	"sync"
	"testing"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/slithub/conversation"
	"gitea.dev/models/slithub/erasure"
	"gitea.dev/models/unittest"

	_ "gitea.dev/models"
	_ "gitea.dev/models/actions"
	_ "gitea.dev/models/asymkey"
	_ "gitea.dev/models/auth"
	_ "gitea.dev/models/slithub/audit"
	_ "gitea.dev/models/slithub/credential"
	_ "gitea.dev/models/slithub/delegation"
	_ "gitea.dev/models/slithub/identity"
	_ "gitea.dev/models/slithub/policy"
	_ "gitea.dev/models/slithub/runner"
	_ "gitea.dev/models/slithub/serviceaccount"
	_ "gitea.dev/models/slithub/setting"
	_ "gitea.dev/models/slithub/signin"
	_ "gitea.dev/models/slithub/ssoenforce"
	_ "gitea.dev/models/slithub/stream"
	_ "gitea.dev/models/slithub/team"
	_ "gitea.dev/models/slithub/tokenscope"
	// every table an erasure cleaner reads (the list of models/slithub/erasure/cleaner_test.go)
	_ "gitea.dev/models/slithub/group"
	_ "gitea.dev/models/slithub/mergerule"
	_ "gitea.dev/models/slithub/repodeletion"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	unittest.MainTest(m)
}

func add(t *testing.T, issueID int64) *issues_model.Comment {
	c := &issues_model.Comment{Type: issues_model.CommentTypeComment, IssueID: issueID, PosterID: 2}
	require.NoError(t, db.Insert(t.Context(), c))
	return c
}

func thread(t *testing.T, issueID int64) (root, reply *issues_model.Comment) {
	root, reply = add(t, issueID), add(t, issueID)
	require.NoError(t, conversation.RecordReply(t.Context(), root, reply))
	return root, reply
}

func count(t *testing.T, issueID int64) int {
	n, err := conversation.CountOpenThreads(t.Context(), issueID)
	require.NoError(t, err)
	return n
}

func TestRecordReply(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	root := add(t, 1)
	replies := []*issues_model.Comment{add(t, 1), add(t, 1)}
	var wg sync.WaitGroup
	for _, r := range replies {
		c := *root
		wg.Go(func() { assert.NoError(t, conversation.RecordReply(t.Context(), &c, r)) })
	}
	wg.Wait()
	threads, err := conversation.ListByIssue(t.Context(), 1)
	require.NoError(t, err)
	require.Len(t, threads, 1)
	assert.Equal(t, root.ID, threads[0].RootID)
	assert.ElementsMatch(t, []int64{replies[0].ID, replies[1].ID}, threads[0].ReplyIDs)
	unittest.AssertCount(t, &conversation.CommentThread{IssueID: 1}, 3)

	require.NoError(t, conversation.SetResolved(t.Context(), root.ID, 2, true))
	require.NoError(t, conversation.RecordReply(t.Context(), root, add(t, 1)))
	assert.Equal(t, 0, count(t, 1), "a reply leaves a resolved thread resolved")
}

func TestRootOf(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	root, reply := thread(t, 1)
	for id, want := range map[int64]int64{root.ID: root.ID, reply.ID: root.ID, 999999: 999999} {
		got, err := conversation.RootOf(t.Context(), id)
		require.NoError(t, err)
		assert.Equal(t, want, got)
	}
}

func TestSetResolved(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	root, _ := thread(t, 1)
	row := func() *conversation.CommentThread {
		return unittest.AssertExistsAndLoadBean(t, &conversation.CommentThread{CommentID: root.ID})
	}
	require.NoError(t, conversation.SetResolved(t.Context(), root.ID, 2, true))
	first := row()
	assert.EqualValues(t, 2, first.ResolvedBy)
	assert.Positive(t, first.ResolvedUnix)
	require.NoError(t, conversation.SetResolved(t.Context(), root.ID, 4, true))
	assert.EqualValues(t, 2, row().ResolvedBy)

	_, err := erasure.RunCleaners(t.Context(), 2)
	require.NoError(t, err)
	assert.Zero(t, row().ResolvedBy)
	assert.Positive(t, row().ResolvedUnix, "still resolved")

	require.NoError(t, conversation.SetResolved(t.Context(), root.ID, 4, false))
	assert.Zero(t, row().ResolvedUnix)
}

func TestCountOpenThreads(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	open, _ := thread(t, 1)
	resolved, _ := thread(t, 1)
	require.NoError(t, conversation.SetResolved(t.Context(), resolved.ID, 2, true))
	add(t, 1) // a comment without a reply
	_, onlyReply := thread(t, 1)
	orphanRoot, _ := thread(t, 1)
	thread(t, 2)
	for _, id := range []int64{onlyReply.ID, orphanRoot.ID} {
		_, err := db.DeleteByID[issues_model.Comment](t.Context(), id)
		require.NoError(t, err)
	}
	assert.Equal(t, 1, count(t, 1))
	has, err := conversation.HasReply(t.Context(), open.ID)
	require.NoError(t, err)
	assert.True(t, has)
}

func TestDeleteRepoRows(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	thread(t, 1)
	require.NoError(t, conversation.DeleteRepoRows(t.Context(), 1))
	unittest.AssertCount(t, &conversation.CommentThread{}, 0)
}
