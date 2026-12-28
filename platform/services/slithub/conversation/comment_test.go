// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package conversation // slithub: BR-COLLAB-02-001

import (
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
	"time"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/limit"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// setLimit stores one instance value for the test.
func setLimit(t *testing.T, key string, v int64) {
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: key, Value: v}})
	t.Cleanup(func() { registry.Replace(nil) })
}

const issueID = 9001

func addReview(t *testing.T, issue, reviewer int64, typ issues_model.ReviewType) *issues_model.Review {
	r := &issues_model.Review{IssueID: issue, ReviewerID: reviewer, Type: typ}
	require.NoError(t, db.Insert(t.Context(), r))
	return r
}

func addComment(t *testing.T, c issues_model.Comment, age time.Duration) *issues_model.Comment {
	c.CreatedUnix = timeutil.TimeStamp(time.Now().Add(-age).Unix())
	_, err := db.GetEngine(t.Context()).NoAutoTime().Insert(&c)
	require.NoError(t, err)
	return &c
}

func codeComment(t *testing.T, review int64, line int64, age time.Duration, outdated bool) {
	addComment(t, issues_model.Comment{Type: issues_model.CommentTypeCode, IssueID: issueID, ReviewID: review, TreePath: "f.txt", Line: line, Invalidated: outdated}, age)
}

func TestCheckReplyWindow(t *testing.T) {
	root := &issues_model.Comment{CreatedUnix: timeutil.TimeStamp(time.Now().Unix() - 86400 + 60)}
	assert.NoError(t, CheckReplyWindow(root))
	old := &issues_model.Comment{CreatedUnix: timeutil.TimeStamp(time.Now().Unix() - 86400 - 60)}
	assert.NoError(t, CheckReplyWindow(old), "0 is off")
	setLimit(t, registry.KeyCommentReplyWindow, 1)
	assert.NoError(t, CheckReplyWindow(root))
	assert.ErrorIs(t, CheckReplyWindow(old), ErrReplyWindowClosed{})
}

func TestCheckCodeReply(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	const day = 24 * time.Hour
	const doer, other = 2, 4
	old := addReview(t, issueID, doer, issues_model.ReviewTypeComment)
	empty := addReview(t, issueID, doer, issues_model.ReviewTypeComment)
	fresh := addReview(t, issueID, doer, issues_model.ReviewTypeComment)
	own := addReview(t, issueID, doer, issues_model.ReviewTypePending)
	hidden := addReview(t, issueID, other, issues_model.ReviewTypePending)
	foreign := addReview(t, issueID+1, doer, issues_model.ReviewTypeComment)

	codeComment(t, old.ID, 3, 2*day, false)
	codeComment(t, fresh.ID, 3, time.Minute, false)
	codeComment(t, hidden.ID, 5, 2*day, false) // only another user's pending comment
	codeComment(t, fresh.ID, 5, time.Minute, true)
	codeComment(t, old.ID, 6, 3*day, true) // inside a review a live comment wins over an older outdated one
	codeComment(t, old.ID, 6, time.Minute, false)
	codeComment(t, old.ID, -3, 2*day, false)
	codeComment(t, old.ID, 0, 2*day, false)
	codeComment(t, fresh.ID, 7, time.Minute, false)
	addComment(t, issues_model.Comment{Type: issues_model.CommentTypeCode, IssueID: issueID + 1, ReviewID: foreign.ID, TreePath: "f.txt", Line: 3}, time.Minute)
	addComment(t, issues_model.Comment{Type: issues_model.CommentTypeCode, IssueID: issueID, ReviewID: old.ID, TreePath: "z.txt", Line: 2}, 2*day)

	check := func(line int64, pending bool, review int64) error {
		return CheckCodeReply(t.Context(), issueID, doer, "f.txt", line, pending, review)
	}
	for _, window := range []int64{0, 1} {
		setLimit(t, registry.KeyCommentReplyWindow, window)
		for name, id := range map[string]int64{"missing": 999999, "foreign": foreign.ID, "another user's pending": hidden.ID} {
			err := check(3, false, id)
			assert.ErrorIs(t, err, ErrReplyReviewNotExist{}, name)
			assert.ErrorIs(t, err, util.ErrNotExist, name)
		}
		assert.NoError(t, check(7, false, own.ID), "own pending review on an open line")
	}
	closed := ErrReplyWindowClosed{}
	assert.ErrorIs(t, check(3, false, old.ID), closed)
	assert.ErrorIs(t, check(3, false, empty.ID), closed, "the line's oldest thread decides")
	assert.NoError(t, check(3, false, fresh.ID), "a fresh root on the closed line")
	assert.NoError(t, check(3, true, old.ID), "a pending comment is no reply")
	assert.NoError(t, check(3, false, 0))
	assert.NoError(t, check(5, false, empty.ID), "another user's pending comment starts no thread")
	assert.NoError(t, check(6, false, old.ID))
	assert.ErrorIs(t, check(-3, false, old.ID), closed)
	assert.ErrorIs(t, check(0, false, old.ID), closed)
	// line 0 on a path with only a line comment: the upstream takes it for a reply, but no thread starts there
	assert.NoError(t, CheckCodeReply(t.Context(), issueID, doer, "z.txt", 0, false, old.ID))
}

func TestCheckCap(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	const doer, other = 2, 4
	done := addReview(t, issueID, other, issues_model.ReviewTypeComment)
	mine := addReview(t, issueID, doer, issues_model.ReviewTypePending)
	theirs := addReview(t, issueID, other, issues_model.ReviewTypePending)
	for _, c := range []issues_model.Comment{
		{Type: issues_model.CommentTypeComment},
		{Type: issues_model.CommentTypeCode, ReviewID: done.ID},
		{Type: issues_model.CommentTypeCode, ReviewID: mine.ID},
		{Type: issues_model.CommentTypeCode, ReviewID: theirs.ID}, // not counted
		{Type: issues_model.CommentTypeCode, ReviewID: 999999},    // not counted
		{Type: issues_model.CommentTypeClose},                     // not counted
		{Type: issues_model.CommentTypeReview, ReviewID: done.ID}, // not counted
	} {
		c.IssueID = issueID
		addComment(t, c, 0)
	}
	setLimit(t, registry.KeyCommentMaxPerObject, 4)
	assert.NoError(t, CheckCap(t.Context(), issueID, doer))
	setLimit(t, registry.KeyCommentMaxPerObject, 3)
	err := CheckCap(t.Context(), issueID, doer)
	assert.ErrorIs(t, err, ErrCommentLimit{Max: 3})
	assert.EqualError(t, err, "This issue or change request has reached its limit of 3 comments.")
}

func TestRefusals(t *testing.T) {
	for _, c := range []struct {
		err    error
		status int
	}{
		{ErrReplyWindowClosed{}, 403},
		{ErrCommentLimit{Max: 1}, 422},
		{ErrReplyReviewNotExist{}, 404},
		{ErrResolveDenied{}, 403},
		{ErrNoReplies{}, 422},
	} {
		r, ok := limit.AsRefusal(c.err)
		require.True(t, ok, c.err.Error())
		assert.Equal(t, c.status, r.RefusalStatus(), c.err.Error())
		assert.Empty(t, r.RetryAfterSeconds())
	}
}

func TestNoServiceImports(t *testing.T) {
	entries, err := os.ReadDir(".")
	require.NoError(t, err)
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), e.Name(), nil, parser.ImportsOnly)
		require.NoError(t, err)
		for _, i := range f.Imports {
			assert.NotContains(t, i.Path.Value, "gitea.dev/services/", e.Name())
			assert.NotContains(t, i.Path.Value, "gitea.dev/routers/", e.Name())
		}
	}
}

func TestMentionEditPendingReview(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	for typ, want := range map[issues_model.ReviewType]int{issues_model.ReviewTypePending: 0, issues_model.ReviewTypeComment: 1} {
		review := addReview(t, 2, doer.ID, typ)
		c := addComment(t, issues_model.Comment{Type: issues_model.CommentTypeCode, IssueID: 2, ReviewID: review.ID, PosterID: doer.ID, Content: "@user4"}, 0)
		added, err := MentionEdit(t.Context(), doer, c, "")
		require.NoError(t, err)
		assert.Len(t, added, want, "review type %d", typ)
	}
}
