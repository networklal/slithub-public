// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package user_test // slithub: BR-IAM-04-001

import (
	"net/http"
	"testing"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	"gitea.dev/routers/web/user"
	"gitea.dev/services/context"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// User 4 wrote issue 6 and change request 12 of org3/repo3 and watches the repository.
func TestSubscriptionsNeedTheUnitOfTheItem(t *testing.T) {
	defer test.MockVariableValue(&setting.UI.IssuePagingNum, 20)()
	code, issues, pulls := unit.TypeCode, unit.TypeIssues, unit.TypePullRequests
	for _, c := range []struct {
		units []unit.Type
		query string
		want  []int64
	}{
		{[]unit.Type{code}, "", nil},
		{[]unit.Type{code, issues}, "", []int64{6}},
		{[]unit.Type{code, issues}, "?issueType=pulls", nil},
		{[]unit.Type{code, pulls}, "", []int64{12}},
		{[]unit.Type{code, issues, pulls}, "", []int64{6, 12}},
	} {
		require.NoError(t, unittest.PrepareTestDatabase())
		e := db.GetEngine(t.Context())
		_, err := e.Exec("UPDATE team SET authorize = 0 WHERE id = 2")
		require.NoError(t, err)
		_, err = e.Where("team_id = 2").Delete(new(organization.TeamUnit))
		require.NoError(t, err)
		for _, u := range c.units {
			require.NoError(t, db.Insert(t.Context(), &organization.TeamUnit{OrgID: 3, TeamID: 2, Type: u, AccessMode: perm.AccessModeRead}))
		}
		_, err = e.Exec("UPDATE issue SET poster_id = 4 WHERE id IN (6, 12)")
		require.NoError(t, err)
		require.NoError(t, db.Insert(t.Context(), &repo_model.Watch{UserID: 4, RepoID: 3, Mode: repo_model.WatchModeNormal, IncludeIssues: true, IncludePullRequests: true}))

		ctx, _ := contexttest.MockContext(t, "notifications/subscriptions"+c.query)
		contexttest.LoadUser(t, ctx, 4)
		user.NotificationSubscriptions(ctx)
		require.Equal(t, http.StatusOK, ctx.Resp.WrittenStatus())
		list, _ := ctx.Data["Issues"].(issues_model.IssueList)
		var got []int64
		for _, issue := range list {
			if issue.RepoID == 3 {
				got = append(got, issue.ID)
			}
		}
		assert.ElementsMatch(t, c.want, got, "units %v %s", c.units, c.query)
		assert.Equal(t, len(list), ctx.Data["Page"].(*context.Pagination).Paginator.Total(), "pager, units %v %s", c.units, c.query)
	}

	// the watching tab: the repository is listed with the team, and not once the person left it
	watched := func() bool {
		ctx, _ := contexttest.MockContext(t, "notifications/watching")
		contexttest.LoadUser(t, ctx, 4)
		ctx.IsSigned = true
		user.NotificationWatching(ctx)
		require.Equal(t, http.StatusOK, ctx.Resp.WrittenStatus())
		for _, repo := range ctx.Data["Repos"].(repo_model.RepositoryList) {
			if repo.ID == 3 {
				return true
			}
		}
		return false
	}
	assert.True(t, watched())
	e := db.GetEngine(t.Context())
	_, err := e.Where("uid = 4 AND team_id = 2").Delete(new(organization.TeamUser))
	require.NoError(t, err)
	_, err = e.Exec("DELETE FROM access WHERE user_id = 4 AND repo_id = 3")
	require.NoError(t, err)
	assert.False(t, watched())
}
