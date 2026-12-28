// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package notify // slithub: BR-IAM-03-008

import (
	"context"
	"net/http"
	"strings"
	"testing"

	activities_model "gitea.dev/models/activities"
	"gitea.dev/models/db"
	slithub_ssoenforce_model "gitea.dev/models/slithub/ssoenforce"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/json"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"xorm.io/xorm/contexts"
)

// beforeQuery runs do once, just before the first query that reads the notification table and whose SQL contains match.
// The engine keeps its hooks, so a spent hook stays silent.
type beforeQuery struct {
	match string
	do    func()
}

func (h *beforeQuery) BeforeProcess(c *contexts.ContextHook) (context.Context, error) {
	sql := strings.NewReplacer("`", "", `"`, "").Replace(c.SQL) // the quotes differ per database
	if h.do != nil && strings.HasPrefix(sql, "SELECT") && strings.Contains(sql, "FROM notification WHERE") && strings.Contains(sql, h.match) {
		do := h.do
		h.do = nil
		do()
	}
	return c.Ctx, nil
}

func (*beforeQuery) AfterProcess(*contexts.ContextHook) error { return nil }

// TestListNotificationsCountAndPageAgree: BR-IAM-03-008, SEC-S33a: the first notification of an organisation that hides
// itself behind SSO arrives while the request runs, after the owners were looked up. It shows neither in X-Total-Count
// nor in the page links, and the page stays full (contract X17 4.4, security review r3).
func TestListNotificationsCountAndPageAgree(t *testing.T) {
	const visible, token = 5, 991
	insert := func(t *testing.T, repo, updated int64) {
		_, err := db.GetEngine(t.Context()).NoAutoTime().Insert(&activities_model.Notification{
			UserID: 2, RepoID: repo, Status: activities_model.NotificationStatusUnread, Source: activities_model.NotificationSourceRepository,
			UpdatedBy: 1, CreatedUnix: timeutil.TimeStamp(updated), UpdatedUnix: timeutil.TimeStamp(updated),
		})
		require.NoError(t, err)
	}
	seed := func(t *testing.T) {
		require.NoError(t, unittest.PrepareTestDatabase())
		_, err := db.GetEngine(t.Context()).Where("user_id = 2").Delete(new(activities_model.Notification))
		require.NoError(t, err)
		for i := range visible {
			insert(t, 1, int64(1000+i))
		}
		require.NoError(t, slithub_ssoenforce_model.InsertEnforcement(t.Context(), 3, 1))
		slithub_ssoenforce_model.ResetCache()
		t.Cleanup(func() {
			require.NoError(t, slithub_ssoenforce_model.DeleteEnforcement(context.Background(), 3))
			slithub_ssoenforce_model.ResetCache()
		})
	}
	// list answers the total, the link header and the repository names of the first page
	list := func(t *testing.T) (string, string, []string) {
		ctx, resp := contexttest.MockAPIContext(t, "GET /api/v1/notifications?limit=2")
		contexttest.LoadUser(t, ctx, 2)
		ctx.Data[middleware.ContextDataKeyAuthCredential] = "access-token:991"
		ListNotifications(ctx)
		require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
		var threads []*api.NotificationThread
		require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &threads))
		names := make([]string, 0, len(threads))
		for _, n := range threads {
			require.NotNil(t, n.Repository)
			names = append(names, n.Repository.FullName)
		}
		return resp.Header().Get("X-Total-Count"), resp.Header().Get("Link"), names
	}
	own := []string{"user2/repo1", "user2/repo1"}

	for name, match := range map[string]string{"before the count": "count(*)", "before the page": "ORDER BY"} {
		t.Run(name, func(t *testing.T) {
			seed(t)
			hook := &beforeQuery{match: match, do: func() { insert(t, 3, 2000) }}
			unittest.GetXORMEngine().AddHook(hook)
			t.Cleanup(func() { hook.do = nil })
			total, link, names := list(t)
			require.Nil(t, hook.do, "the notification arrived during the request")
			unittest.AssertExistsAndLoadBean(t, &activities_model.Notification{UserID: 2, RepoID: 3})
			assert.Equal(t, "5", total)
			assert.Contains(t, link, `page=3>; rel="last"`)
			assert.Equal(t, own, names)

			total, link, names = list(t)
			assert.Equal(t, "5", total, "the next request, which finds the hidden owner")
			assert.Contains(t, link, `page=3>; rel="last"`)
			assert.Equal(t, own, names)
		})
	}

	t.Run("an authorized token", func(t *testing.T) {
		seed(t)
		insert(t, 3, 2000)
		insert(t, 3, 2001)
		_, err := slithub_ssoenforce_model.InsertAuthorization(t.Context(), &slithub_ssoenforce_model.Authorization{OwnerID: 3, UserID: 2, Kind: slithub_ssoenforce_model.KindToken, CredentialID: token, CreatedBy: 2})
		require.NoError(t, err)
		total, link, names := list(t)
		assert.Equal(t, "7", total)
		assert.Contains(t, link, `page=4>; rel="last"`)
		assert.Equal(t, []string{"org3/repo3", "org3/repo3"}, names)
	})
}
