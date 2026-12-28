// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package user // slithub: BR-SEARCH-04-027, BR-SEARCH-04-029, BR-IAM-03-008

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	activities_model "gitea.dev/models/activities"
	"gitea.dev/models/auth"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/slithub/oauthapproval"
	"gitea.dev/models/slithub/ssoenforce"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/base"
	"gitea.dev/modules/session"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/test"
	webcontext "gitea.dev/services/context"
	"gitea.dev/services/contexttest"
	"gitea.dev/services/slithub/todo"

	"github.com/PuerkitoBio/goquery"
	"github.com/stretchr/testify/require"
)

func TestNotificationsPerPageClamp(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	const capRows = 3
	t.Cleanup(test.MockVariableValue(&setting.API.MaxResponseItems, capRows))
	for range capRows + 1 {
		require.NoError(t, db.Insert(t.Context(), &activities_model.Notification{
			UserID: 2, RepoID: 1, Status: activities_model.NotificationStatusUnread,
			Source: activities_model.NotificationSourceRepository,
		}))
	}
	for _, tc := range []struct{ perPage, want int }{{-1, 1}, {1000000000, capRows}} {
		ctx, _ := contexttest.MockContext(t, fmt.Sprintf("/notifications?perPage=%d", tc.perPage))
		contexttest.LoadUser(t, ctx, 2)
		Notifications(ctx)
		require.Equal(t, http.StatusOK, ctx.Resp.WrittenStatus())
		require.Len(t, ctx.Data["Notifications"], tc.want, "perPage=%d", tc.perPage)
	}
}

// A nonpositive configured maximum must not lift the LIMIT: the page is capped at the fallback (1) and the pager agrees.
func TestNotificationsPerPageNonpositiveMax(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	for range 3 {
		require.NoError(t, db.Insert(t.Context(), &activities_model.Notification{
			UserID: 2, RepoID: 1, Status: activities_model.NotificationStatusUnread,
			Source: activities_model.NotificationSourceRepository,
		}))
	}
	for _, limit := range []int{0, -5} {
		t.Cleanup(test.MockVariableValue(&setting.API.MaxResponseItems, limit))
		for _, perPage := range []int{20, 1000000000} {
			ctx, _ := contexttest.MockContext(t, fmt.Sprintf("/notifications?perPage=%d", perPage))
			contexttest.LoadUser(t, ctx, 2)
			Notifications(ctx)
			require.Equal(t, http.StatusOK, ctx.Resp.WrittenStatus())
			require.Len(t, ctx.Data["Notifications"], 1, "max=%d perPage=%d", limit, perPage)
		}
	}
}

func TestNotificationsAccessRequestSSO(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	require.NoError(t, oauthapproval.UpsertRequest(ctx, 3, 2, 4, "need ci"))
	_, err := db.GetEngine(ctx).Exec("INSERT INTO login_source (type, name, is_active, is_sync_enabled, cfg, created_unix, updated_unix) VALUES (?, ?, ?, ?, ?, 0, 0)",
		auth.SAML, "todo-sso", true, false, `{"OrgID":3}`)
	require.NoError(t, err)
	var sourceID int64
	found, err := db.GetEngine(ctx).Table("login_source").Where("name = ?", "todo-sso").Cols("id").Get(&sourceID)
	require.NoError(t, err)
	require.True(t, found)
	require.NoError(t, db.Insert(ctx, &user_model.ExternalLoginUser{ExternalID: "todo-owner", UserID: 2, LoginSourceID: sourceID}))
	require.NoError(t, ssoenforce.InsertEnforcement(ctx, 3, 1))
	ssoenforce.ResetCache()
	t.Cleanup(func() {
		defer ssoenforce.ResetCache()
		require.NoError(t, ssoenforce.DeleteEnforcement(context.Background(), 3))
	})

	requests := func(sess session.Store) []*todo.Request {
		t.Helper()
		page, _ := contexttest.MockContext(t, "/notifications", contexttest.MockContextOption{SessionStore: sess})
		contexttest.LoadUser(t, page, 2)
		Notifications(page)
		require.Equal(t, http.StatusOK, page.Resp.WrittenStatus())
		return page.Data["SlithubTodoRequests"].([]*todo.Request)
	}
	signed := session.NewMockMemStore("todo-signed")
	require.NoError(t, signed.Set(session.KeySlithubSSOUID, int64(2)))
	require.NoError(t, signed.Set(session.KeySlithubSSOSource, sourceID))
	require.NoError(t, signed.Set(session.KeySlithubSSOUntil, time.Now().Add(time.Hour).Unix()))
	visible := requests(signed)
	require.Len(t, visible, 1)
	require.Equal(t, "org3", visible[0].Org)
	require.Equal(t, "user4", visible[0].Member)
	require.Empty(t, requests(session.NewMockMemStore("todo-plain")))
}

func TestPipelineCheckboxLabels(t *testing.T) {
	ctx, _ := contexttest.MockContext(t, "/notifications", contexttest.MockContextOption{Render: templates.PageRenderer()})
	repo := &repo_model.Repository{OwnerName: "owner", Name: "project"}
	rows := activities_model.NotificationList{
		{ID: 1, Repository: repo, Source: activities_model.NotificationSourceCommit, CommitID: strings.Repeat("ab", 20)},
		{ID: 2, Repository: repo, Source: activities_model.NotificationSourceCommit, CommitID: strings.Repeat("cd", 20)},
	}
	out, err := ctx.RenderToHTML(tplNotificationDiv, map[string]any{
		"Notifications": rows, "PageType": "unread", "Link": ctx.Link,
		"Page":           webcontext.NewPagerBuilder(ctx).TotalCount(2).PerPageLimit(20).CurPage(1).Build(),
		"PageGlobalData": map[string]any{"GetNotificationUnreadCount": func() int { return 2 }},
	})
	require.NoError(t, err)
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(string(out)))
	require.NoError(t, err)
	var labels []string
	for _, row := range rows {
		box := doc.Find(fmt.Sprintf(`#notification_%d input[type="checkbox"][name="ids"]`, row.ID))
		require.Equal(t, 1, box.Length())
		label, ok := box.Attr("aria-label")
		require.True(t, ok)
		require.Contains(t, label, base.ShortSha(row.CommitID))
		labels = append(labels, label)
	}
	require.NotEqual(t, labels[0], labels[1])
}
