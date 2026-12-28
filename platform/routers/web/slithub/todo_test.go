// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"
	"net/url"
	"strconv"
	"testing"

	activities_model "gitea.dev/models/activities"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type todoSession struct{ m map[any]any }

func (s *todoSession) Set(k, v any) error                               { s.m[k] = v; return nil }
func (s *todoSession) Get(k any) any                                    { return s.m[k] }
func (s *todoSession) Delete(k any) error                               { delete(s.m, k); return nil }
func (s *todoSession) ID() string                                       { return "" }
func (s *todoSession) Release() error                                   { return nil }
func (s *todoSession) Flush() error                                     { s.m = map[any]any{}; return nil }
func (s *todoSession) Destroy(http.ResponseWriter, *http.Request) error { return nil }

func TestManualTodoMarker(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	_, err := db.GetEngine(t.Context()).Where("issue_id = 1 AND user_id = 4").Delete(new(activities_model.Notification))
	require.NoError(t, err)
	post := func(userID, repoID int64, action string, form url.Values) (*todoSession, *http.Response) {
		sess := &todoSession{m: map[any]any{}}
		ctx, resp := contexttest.MockContext(t, "POST user2/repo1/issues/1/todo", contexttest.MockContextOption{SessionStore: sess})
		contexttest.LoadRepo(t, ctx, repoID)
		contexttest.LoadUser(t, ctx, userID)
		ctx.SetPathParam("index", "1")
		if form == nil {
			form = url.Values{"action": {action}}
		}
		contexttest.MockRequestPostForm(ctx.Req, form)
		ManualTodo(ctx)
		return sess, resp.Result()
	}

	_, err = db.GetEngine(t.Context()).Where("user_id = 4 AND repo_id = 1").Delete(new(repo_model.Watch))
	require.NoError(t, err)
	require.NoError(t, db.Insert(t.Context(), &repo_model.Watch{UserID: 4, RepoID: 1, Mode: repo_model.WatchModeDont}))
	sess, got := post(4, 1, "add", nil)
	assert.Equal(t, http.StatusSeeOther, got.StatusCode)
	assert.Nil(t, sess.Get("slithub_todo_added"), "a muted repository gives no to-do and no marker")

	_, err = db.GetEngine(t.Context()).Where("user_id = 4 AND repo_id = 1").Delete(new(repo_model.Watch))
	require.NoError(t, err)
	sess, got = post(4, 1, "add", nil)
	assert.Equal(t, http.StatusSeeOther, got.StatusCode)
	assert.Equal(t, "/user2/repo1/issues/1", got.Header.Get("Location"))
	assert.Equal(t, "1", sess.Get("slithub_todo_added"))
	n, err := activities_model.GetIssueNotification(t.Context(), 4, 1)
	require.NoError(t, err)
	assert.Equal(t, activities_model.NotificationStatusUnread, n.Status)

	_, got = post(4, 1, "done", nil)
	assert.Equal(t, http.StatusSeeOther, got.StatusCode)
	n, err = activities_model.GetIssueNotification(t.Context(), 4, 1)
	require.NoError(t, err)
	assert.Equal(t, activities_model.NotificationStatusRead, n.Status)

	_, got = post(4, 1, "bogus", nil)
	assert.Equal(t, http.StatusBadRequest, got.StatusCode)
}

func TestBulkTodoOwnRowsOnly(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	mine := &activities_model.Notification{UserID: 4, RepoID: 1, Status: activities_model.NotificationStatusUnread, Source: activities_model.NotificationSourceIssue, IssueID: 9501, UpdatedBy: 1}
	theirs := &activities_model.Notification{UserID: 2, RepoID: 1, Status: activities_model.NotificationStatusUnread, Source: activities_model.NotificationSourceIssue, IssueID: 9502, UpdatedBy: 1}
	require.NoError(t, db.Insert(ctx, mine))
	require.NoError(t, db.Insert(ctx, theirs))
	c, resp := contexttest.MockContext(t, "POST /notifications/bulk")
	contexttest.LoadUser(t, c, 4)
	contexttest.MockRequestPostForm(c.Req, url.Values{"ids": {todoItoa(mine.ID), todoItoa(theirs.ID)}, "action": {"done"}, "type": {"unread"}})
	BulkTodo(c)
	got := resp.Result()
	assert.Equal(t, http.StatusSeeOther, got.StatusCode)
	assert.Equal(t, "/notifications?type=unread", got.Header.Get("Location"))
	a, err := activities_model.GetNotificationByID(ctx, mine.ID)
	require.NoError(t, err)
	b, err := activities_model.GetNotificationByID(ctx, theirs.ID)
	require.NoError(t, err)
	assert.Equal(t, activities_model.NotificationStatusRead, a.Status)
	assert.Equal(t, activities_model.NotificationStatusUnread, b.Status)
}

func TestBulkTodoInput(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	mk := func(issue int64) *activities_model.Notification {
		n := &activities_model.Notification{UserID: 4, RepoID: 1, Status: activities_model.NotificationStatusUnread, Source: activities_model.NotificationSourceIssue, IssueID: issue, UpdatedBy: 1}
		require.NoError(t, db.Insert(ctx, n))
		return n
	}
	status := func(n *activities_model.Notification) activities_model.NotificationStatus {
		got, err := activities_model.GetNotificationByID(ctx, n.ID)
		require.NoError(t, err)
		return got.Status
	}
	post := func(form url.Values) int {
		c, resp := contexttest.MockContext(t, "POST /notifications/bulk")
		contexttest.LoadUser(t, c, 4)
		contexttest.MockRequestPostForm(c.Req, form)
		BulkTodo(c)
		return resp.Result().StatusCode
	}
	a, b := mk(9601), mk(9602)
	assert.Equal(t, http.StatusBadRequest, post(url.Values{"ids": {todoItoa(a.ID)}, "action": {"bogus"}}), "an unknown action")
	assert.Equal(t, activities_model.NotificationStatusUnread, status(a))
	assert.Equal(t, http.StatusBadRequest, post(url.Values{"ids": {todoItoa(a.ID) + "," + todoItoa(b.ID)}, "action": {"done"}}), "a comma list is not a repeated field")
	assert.Equal(t, activities_model.NotificationStatusUnread, status(a))
	assert.Equal(t, activities_model.NotificationStatusUnread, status(b))

	many := make([]*activities_model.Notification, 0, 101)
	ids := make([]string, 0, 101)
	for i := range 101 {
		n := mk(int64(9700 + i))
		many, ids = append(many, n), append(ids, todoItoa(n.ID))
	}
	assert.Equal(t, http.StatusSeeOther, post(url.Values{"ids": ids, "action": {"done"}}))
	assert.Equal(t, activities_model.NotificationStatusRead, status(many[99]))
	assert.Equal(t, activities_model.NotificationStatusUnread, status(many[100]), "101 repeated ids change the first 100")
}

func todoItoa(n int64) string { return strconv.FormatInt(n, 10) }
