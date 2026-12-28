// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ssoenforce

import (
	"context"
	"testing"

	activities_model "gitea.dev/models/activities"
	"gitea.dev/models/db"
	slithub_ssoenforce_model "gitea.dev/models/slithub/ssoenforce"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/session"
	"gitea.dev/modules/timeutil"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	visibleNotifications = 50
	hiddenNotifications  = 15
)

// seedNotifications gives user 2 fifty unread notifications on repository 1 (his own) and fifteen on repository 3
// (org 3), mixed in time, and nothing else.
func seedNotifications(t *testing.T, ctx context.Context) *user_model.User {
	require.NoError(t, unittest.PrepareTestDatabase())
	slithub_ssoenforce_model.ResetCache()
	user2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	_, err := db.GetEngine(ctx).Where("user_id = ?", user2.ID).Delete(new(activities_model.Notification))
	require.NoError(t, err)
	base := timeutil.TimeStampNow()
	hidden := 0
	for i := range visibleNotifications + hiddenNotifications {
		repo := int64(1)
		if i%4 == 1 && hidden < hiddenNotifications {
			repo, hidden = 3, hidden+1
		}
		n := &activities_model.Notification{
			UserID: user2.ID, RepoID: repo, Status: activities_model.NotificationStatusUnread,
			Source: activities_model.NotificationSourceIssue, IssueID: int64(1000 + i), UpdatedBy: 1,
			CreatedUnix: base, UpdatedUnix: base + timeutil.TimeStamp(i),
		}
		_, err := db.GetEngine(ctx).NoAutoTime().Insert(n)
		require.NoError(t, err)
	}
	require.Equal(t, hiddenNotifications, hidden)
	return user2
}

func enforceOrg3(t *testing.T, ctx context.Context) {
	require.NoError(t, slithub_ssoenforce_model.InsertEnforcement(ctx, org3, 1))
	slithub_ssoenforce_model.ResetCache()
	t.Cleanup(func() {
		_ = slithub_ssoenforce_model.DeleteEnforcement(context.Background(), org3)
		slithub_ssoenforce_model.ResetCache()
	})
}

func unreadOf(uid int64, page int) activities_model.FindNotificationOptions {
	return activities_model.FindNotificationOptions{
		ListOptions: db.ListOptions{PageSize: 20, Page: page},
		UserID:      uid,
		Status:      []activities_model.NotificationStatus{activities_model.NotificationStatusUnread},
	}
}

// BR-IAM-03-008: the web notification pages are filtered in the query, so each page is full (contract X17 4.4).
func TestNotificationPagesFull(t *testing.T) {
	ctx := t.Context()
	user2 := seedNotifications(t, ctx)
	enforceOrg3(t, ctx)
	sess := session.NewMockMemStore("x17-pages")
	for page, want := range map[int]int{1: 20, 2: 20, 3: 10} {
		nls, err := db.Find[activities_model.Notification](ctx, VisibleNotifications(ctx, map[string]any{}, sess, user2, unreadOf(user2.ID, page)))
		require.NoError(t, err)
		assert.Len(t, nls, want, "page %d", page)
		for _, n := range nls {
			assert.NotEqualValues(t, 3, n.RepoID, "a hidden notification on page %d", page)
		}
	}
	total, err := db.Count[activities_model.Notification](ctx, VisibleNotifications(ctx, map[string]any{}, sess, user2, unreadOf(user2.ID, 1)))
	require.NoError(t, err)
	assert.EqualValues(t, visibleNotifications, total)
}

// BR-IAM-03-008: the REST total (X-Total-Count) does not count what an enforcing organisation hides, so it does not
// disclose how many there are (contract X17 4.4, critic S4).
func TestAPINotificationTotalExcludesHidden(t *testing.T) {
	ctx := t.Context()
	user2 := seedNotifications(t, ctx)
	count := func() int64 {
		n, err := db.Count[activities_model.Notification](ctx, VisibleNotifications(ctx, map[string]any{}, nil, user2, unreadOf(user2.ID, 1)))
		require.NoError(t, err)
		return n
	}
	assert.EqualValues(t, visibleNotifications+hiddenNotifications, count(), "nothing enforces")
	enforceOrg3(t, ctx)
	assert.EqualValues(t, visibleNotifications, count(), "an API request without SSO")
}

// insertUnread adds an unread notification of user uid on repository repo that is newer than the seeded ones.
func insertUnread(t *testing.T, ctx context.Context, uid, repo int64) {
	now := timeutil.TimeStampNow() + 1000
	_, err := db.GetEngine(ctx).NoAutoTime().Insert(&activities_model.Notification{
		UserID: uid, RepoID: repo, Status: activities_model.NotificationStatusUnread,
		Source: activities_model.NotificationSourceRepository, UpdatedBy: 1, CreatedUnix: now, UpdatedUnix: now,
	})
	require.NoError(t, err)
}

// BR-IAM-03-008, SEC-S33a: the visibility decided once holds for every later read with it. A notification of a hidden
// owner that had none when the owners were looked up is not counted and not listed, and neither is one whose repository
// moves to a hidden owner afterwards (security review r3, contract X17 4.4).
func TestVisibleNotificationsHoldForLaterRows(t *testing.T) {
	ctx := t.Context()
	user2 := seedNotifications(t, ctx)
	enforceOrg3(t, ctx)
	_, err := db.GetEngine(ctx).Where("user_id = ? AND repo_id = 3", user2.ID).Delete(new(activities_model.Notification))
	require.NoError(t, err)

	visible := VisibleNotifications(ctx, map[string]any{}, nil, user2, unreadOf(user2.ID, 1))
	read := func() (int64, []*activities_model.Notification) {
		n, err := db.Count[activities_model.Notification](ctx, visible)
		require.NoError(t, err)
		nls, err := db.Find[activities_model.Notification](ctx, visible)
		require.NoError(t, err)
		return n, nls
	}
	total, _ := read()
	require.EqualValues(t, visibleNotifications, total, "no hidden notification yet")

	insertUnread(t, ctx, user2.ID, 3) // the first one of org 3, which enforces already
	insertUnread(t, ctx, 1, 1)        // another user's, on a visible repository
	total, page := read()
	assert.EqualValues(t, visibleNotifications, total, "the later row of a hidden owner is not counted")
	assert.Len(t, page, 20, "and takes no place on the page")
	for _, n := range page {
		assert.EqualValues(t, 1, n.RepoID)
		assert.Equal(t, user2.ID, n.UserID)
	}

	insertUnread(t, ctx, user2.ID, 1)
	total, _ = read()
	assert.EqualValues(t, visibleNotifications+1, total, "a later row of a visible owner is")

	_, err = db.GetEngine(ctx).Exec("UPDATE repository SET owner_id = ? WHERE id = 1", org3)
	require.NoError(t, err)
	total, page = read()
	assert.Zero(t, total, "a repository that moved to a hidden owner is left out")
	assert.Empty(t, page)
}

// BR-IAM-03-008, SEC-S33a: with nothing visible the query matches nothing, for a lookup that found only hidden owners
// and for one that found no owner at all.
func TestVisibleNotificationsNothingVisible(t *testing.T) {
	ctx := t.Context()
	user2 := seedNotifications(t, ctx)
	enforceOrg3(t, ctx)
	_, err := db.GetEngine(ctx).Where("user_id = ? AND repo_id = 1", user2.ID).Delete(new(activities_model.Notification))
	require.NoError(t, err)
	count := func(visible db.FindOptions) int64 {
		n, err := db.Count[activities_model.Notification](ctx, visible)
		require.NoError(t, err)
		return n
	}
	assert.Zero(t, count(VisibleNotifications(ctx, map[string]any{}, nil, user2, unreadOf(user2.ID, 1))), "only hidden owners")

	_, err = db.GetEngine(ctx).Where("user_id = ?", user2.ID).Delete(new(activities_model.Notification))
	require.NoError(t, err)
	none := VisibleNotifications(ctx, map[string]any{}, nil, user2, unreadOf(user2.ID, 1))
	insertUnread(t, ctx, user2.ID, 3)
	assert.Zero(t, count(none), "no owner at the lookup, a hidden one afterwards")
}

// BR-IAM-03-008, SEC-S33a: the web count never answers the caller's earlier total while a unit enforces. Here the total
// still holds hidden notifications that are gone when the owners are looked up, so no hidden owner is found.
func TestVisibleNotificationCountIgnoresEarlierTotal(t *testing.T) {
	ctx := t.Context()
	user2 := seedNotifications(t, ctx)
	enforceOrg3(t, ctx)
	sess := session.NewMockMemStore("x17-total")
	total, err := db.Count[activities_model.Notification](ctx, unreadOf(user2.ID, 1))
	require.NoError(t, err)
	require.EqualValues(t, visibleNotifications+hiddenNotifications, total)
	unread := activities_model.NotificationStatusUnread
	assert.EqualValues(t, visibleNotifications, VisibleNotificationCount(ctx, map[string]any{}, sess, user2, total, unread))

	_, err = db.GetEngine(ctx).Where("user_id = ? AND repo_id = 3", user2.ID).Cols("status").
		Update(&activities_model.Notification{Status: activities_model.NotificationStatusRead})
	require.NoError(t, err)
	assert.EqualValues(t, visibleNotifications, VisibleNotificationCount(ctx, map[string]any{}, sess, user2, total, unread))
}
