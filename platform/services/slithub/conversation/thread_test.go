// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package conversation // slithub: BR-COLLAB-02-001

import (
	"testing"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	conversation_model "gitea.dev/models/slithub/conversation"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/limit"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestShows(t *testing.T) {
	for typ := issues_model.CommentTypeComment; typ <= issues_model.CommentTypeChangeTimeEstimate; typ++ {
		comment := typ == 0 || typ == 21 || typ == 22
		assert.True(t, Shows(FilterAll, typ))
		assert.Equal(t, comment, Shows(FilterComments, typ), typ)
		assert.Equal(t, !comment, Shows(FilterHistory, typ), typ)
	}
}

func TestArrange(t *testing.T) {
	c := func(id int64, typ issues_model.CommentType) *issues_model.Comment {
		return &issues_model.Comment{ID: id, Type: typ}
	}
	// 1 root, 2 event, 3 and 5 replies of 1, 4 the reply of a deleted root
	comments := []*issues_model.Comment{c(1, 0), c(2, issues_model.CommentTypeClose), c(3, 0), c(4, 0), c(5, 0)}
	threads := []*conversation_model.Thread{{RootID: 1, ReplyIDs: []int64{3, 5}}, {RootID: 99, ReplyIDs: []int64{4}}}
	ids := func(list []*issues_model.Comment) (out []int64) {
		for _, x := range list {
			out = append(out, x.ID)
		}
		return out
	}
	top, replies := Arrange(comments, threads, SortOldest)
	assert.Equal(t, []int64{1, 2, 4}, ids(top))
	assert.Equal(t, []int64{3, 5}, ids(replies[1]))
	top, replies = Arrange(comments, threads, SortNewest)
	assert.Equal(t, []int64{4, 2, 1}, ids(top))
	assert.Equal(t, []int64{3, 5}, ids(replies[1]))
}

func TestCanResolveThread(t *testing.T) {
	root := &issues_model.Comment{PosterID: 2}
	assert.False(t, CanResolveThread(nil, root, true))
	assert.True(t, CanResolveThread(&user_model.User{ID: 2}, root, false))
	assert.True(t, CanResolveThread(&user_model.User{ID: 4}, root, true))
	assert.False(t, CanResolveThread(&user_model.User{ID: 4}, root, false))
}

func TestResolveThread(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	author, stranger := &user_model.User{ID: 2}, &user_model.User{ID: 4}
	add := func() *issues_model.Comment {
		c := &issues_model.Comment{Type: issues_model.CommentTypeComment, IssueID: 1, PosterID: author.ID}
		require.NoError(t, db.Insert(t.Context(), c))
		return c
	}
	root := add()
	assert.ErrorIs(t, ResolveThread(t.Context(), author, root, true, true), ErrNoReplies{})
	require.NoError(t, conversation_model.RecordReply(t.Context(), root, add()))
	state := func() int64 {
		return unittest.AssertExistsAndLoadBean(t, &conversation_model.CommentThread{CommentID: root.ID}).ResolvedBy
	}
	assert.ErrorIs(t, ResolveThread(t.Context(), stranger, root, false, true), ErrResolveDenied{})
	assert.Zero(t, state())
	require.NoError(t, ResolveThread(t.Context(), author, root, false, true))
	require.NoError(t, ResolveThread(t.Context(), author, root, false, true))
	assert.Equal(t, author.ID, state())
	require.NoError(t, ResolveThread(t.Context(), stranger, root, true, false))
	assert.Zero(t, state())
	for err, status := range map[error]int{ErrResolveDenied{}: 403, ErrNoReplies{}: 422} {
		r, ok := limit.AsRefusal(err)
		require.True(t, ok)
		assert.Equal(t, status, r.RefusalStatus())
		assert.Empty(t, r.RetryAfterSeconds())
	}
}

func TestActivityViewValues(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	view := func() [2]string {
		f, s, err := ActivityView(t.Context(), 2)
		require.NoError(t, err)
		return [2]string{f, s}
	}
	assert.Equal(t, [2]string{FilterAll, SortOldest}, view())
	require.NoError(t, SetActivityView(t.Context(), 2, FilterHistory, SortNewest))
	require.NoError(t, SetActivityView(t.Context(), 2, FilterComments, ""))
	assert.Equal(t, [2]string{FilterComments, SortNewest}, view())
	for _, bad := range [][2]string{{"bogus", ""}, {"", "bogus"}, {FilterAll, "bogus"}, {"", ""}} {
		err := SetActivityView(t.Context(), 2, bad[0], bad[1])
		assert.ErrorIs(t, err, ErrUnknownView, "%v", bad)
		assert.NotErrorIs(t, err, util.ErrNotExist)
	}
	assert.Equal(t, [2]string{FilterComments, SortNewest}, view())
}

func TestAddedMentions(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	// issue 6 is in the private repository 3 of org3: users 2 and 4 read it, user 5 does not
	issue := unittest.AssertExistsAndLoadBean(t, &issues_model.Issue{ID: 6})
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	added := func(oldContent, newContent string) (out []int64) {
		users, err := AddedMentions(t.Context(), issue, doer, oldContent, newContent)
		require.NoError(t, err)
		for _, u := range users {
			out = append(out, u.ID)
		}
		return out
	}
	assert.Equal(t, []int64{4}, added("hi", "hi @user4 @user2 @user5"), "not the doer, not a user without access")
	assert.Empty(t, added("hi @user4", "edited @user4"))
	require.NoError(t, db.Insert(t.Context(), &user_model.Blocking{BlockerID: 4, BlockeeID: doer.ID}))
	assert.Empty(t, added("hi", "@user4"))
}
