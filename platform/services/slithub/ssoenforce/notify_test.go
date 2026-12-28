// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ssoenforce

import (
	"context"
	"testing"

	activities_model "gitea.dev/models/activities"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	slithub_ssoenforce_model "gitea.dev/models/slithub/ssoenforce"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/session"
	"gitea.dev/modules/timeutil"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestVisibleNotificationCount: BR-IAM-03-008 the web notification list and its counts leave out a notification of a
// protected repository for a member without SSO and keep it with an SSO session (contract X16 4.5, D-149).
func TestVisibleNotificationCount(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	slithub_ssoenforce_model.ResetCache()
	user2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	unread := activities_model.NotificationStatusUnread
	require.NoError(t, db.Insert(ctx, &activities_model.Notification{UserID: user2.ID, RepoID: 3, Status: unread, Source: activities_model.NotificationSourceIssue, IssueID: 2, UpdatedBy: 1}))
	total, err := db.Count[activities_model.Notification](ctx, activities_model.FindNotificationOptions{UserID: user2.ID, Status: []activities_model.NotificationStatus{unread}})
	require.NoError(t, err)
	require.EqualValues(t, 3, total, "fixtures 4 and 5 and the one of org 3")
	list := func() activities_model.NotificationList {
		return activities_model.NotificationList{
			{ID: 4, Repository: unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})},
			{ID: 99, Repository: unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})},
		}
	}
	assert.EqualValues(t, total, VisibleNotificationCount(ctx, nil, nil, user2, total, unread), "nothing enforces")

	_, err = db.GetEngine(ctx).Exec("INSERT INTO login_source (type, name, is_active, is_sync_enabled, cfg, created_unix, updated_unix) VALUES (?, ?, ?, ?, ?, 0, 0)",
		auth_model.SAML, "x16-notify", true, false, `{"OrgID":3}`)
	require.NoError(t, err)
	var src int64
	_, err = db.GetEngine(ctx).Table("login_source").Where("name = ?", "x16-notify").Cols("id").Get(&src)
	require.NoError(t, err)
	link(t, ctx, user2.ID, src) // contract X17 4.3
	require.NoError(t, slithub_ssoenforce_model.InsertEnforcement(ctx, org3, 1))
	slithub_ssoenforce_model.ResetCache()
	t.Cleanup(func() {
		_ = slithub_ssoenforce_model.DeleteEnforcement(context.Background(), org3)
		slithub_ssoenforce_model.ResetCache()
	})

	plain := session.NewMockMemStore("x16-plain")
	assert.EqualValues(t, 2, VisibleNotificationCount(ctx, map[string]any{}, plain, user2, total, unread), "the protected one is left out of the count")
	got := FilterNotificationsWeb(ctx, map[string]any{}, plain, user2, list())
	require.Len(t, got, 1, "and out of the list")
	assert.EqualValues(t, 4, got[0].ID)

	sso := session.NewMockMemStore("x16-sso")
	require.NoError(t, sso.Set(session.KeySlithubSSOUID, user2.ID))
	require.NoError(t, sso.Set(session.KeySlithubSSOSource, src))
	require.NoError(t, sso.Set(session.KeySlithubSSOUntil, int64(timeutil.TimeStampNow())+3600))
	assert.EqualValues(t, 3, VisibleNotificationCount(ctx, map[string]any{}, sso, user2, total, unread), "an SSO session counts it")
	assert.Len(t, FilterNotificationsWeb(ctx, map[string]any{}, sso, user2, list()), 2, "and lists it")
}
