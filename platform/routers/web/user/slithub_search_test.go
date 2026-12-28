// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package user // slithub: BR-SEARCH-01-030

import (
	"context"
	"net/http"
	"testing"
	"time"

	"gitea.dev/models/auth"
	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/slithub/ssoenforce"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/session"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The qualified dashboard hides an organisation that enforces SSO from a request without it, in rows and counts.
func TestQualifiedDashboardSSO(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	defer test.MockVariableValue(&setting.UI.IssuePagingNum, 100)()
	ctx := t.Context()
	_, err := db.GetEngine(ctx).Exec("INSERT INTO login_source (type, name, is_active, is_sync_enabled, cfg, created_unix, updated_unix) VALUES (?, ?, ?, ?, ?, 0, 0)",
		auth.SAML, "search-sso", true, false, `{"OrgID":3}`)
	require.NoError(t, err)
	var sourceID int64
	found, err := db.GetEngine(ctx).Table("login_source").Where("name = ?", "search-sso").Cols("id").Get(&sourceID)
	require.NoError(t, err)
	require.True(t, found)
	require.NoError(t, db.Insert(ctx, &user_model.ExternalLoginUser{ExternalID: "search-owner", UserID: 2, LoginSourceID: sourceID}))
	require.NoError(t, ssoenforce.InsertEnforcement(ctx, 3, 1))
	ssoenforce.ResetCache()
	t.Cleanup(func() {
		defer ssoenforce.ResetCache()
		require.NoError(t, ssoenforce.DeleteEnforcement(context.Background(), 3))
	})

	require.NoError(t, db.Insert(ctx, &issues_model.Issue{RepoID: 3, Index: 99, PosterID: 2, Title: "closed", IsClosed: true}))

	signed := session.NewMockMemStore("search-signed")
	require.NoError(t, signed.Set(session.KeySlithubSSOUID, int64(2)))
	require.NoError(t, signed.Set(session.KeySlithubSSOSource, sourceID))
	require.NoError(t, signed.Set(session.KeySlithubSSOUntil, time.Now().Add(time.Hour).Unix()))

	// repositories of the rows, and the two tab counts
	page := func(sess session.Store) (map[int64]int, [2]int64) {
		t.Helper()
		page, _ := contexttest.MockContext(t, "/issues?q=is:issue", contexttest.MockContextOption{SessionStore: sess})
		contexttest.LoadUser(t, page, 2)
		Issues(page)
		require.Equal(t, http.StatusOK, page.Resp.WrittenStatus())
		repos := map[int64]int{}
		for _, i := range page.Data["Issues"].(issues_model.IssueList) {
			repos[i.RepoID]++
		}
		stats := page.Data["IssueStats"].(*issues_model.IssueStats)
		return repos, [2]int64{stats.OpenCount, stats.ClosedCount}
	}
	withSSO, total := page(signed)
	require.NotZero(t, withSSO[3])
	require.NotZero(t, withSSO[1])
	without, totalWithout := page(session.NewMockMemStore("search-plain"))
	assert.Zero(t, without[3])
	assert.Equal(t, withSSO[1], without[1])
	assert.Less(t, totalWithout[0], total[0])
	assert.Less(t, totalWithout[1], total[1]) // the inserted closed issue of org 3 leaves the closed tab
}
