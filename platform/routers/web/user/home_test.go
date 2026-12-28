// Copyright 2017 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package user

import (
	"net/http"
	"testing"

	"gitea.dev/models/db"                  // slithub: BR-IAM-04-001
	issues_model "gitea.dev/models/issues" // slithub: BR-IAM-04-001
	"gitea.dev/models/organization"        // slithub: BR-IAM-04-001
	"gitea.dev/models/perm"                // slithub: BR-IAM-04-001
	repo_model "gitea.dev/models/repo"
	slithub_userclass_model "gitea.dev/models/slithub/userclass" // slithub: BR-IAM-04-001
	"gitea.dev/models/unit"                                      // slithub: BR-IAM-04-001
	"gitea.dev/models/unittest"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/templates"
	"gitea.dev/services/context"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require" // slithub: BR-IAM-04-001
)

func TestArchivedIssues(t *testing.T) {
	// Arrange
	setting.UI.IssuePagingNum = 1
	assert.NoError(t, unittest.LoadFixtures())

	ctx, _ := contexttest.MockContext(t, "issues")
	contexttest.LoadUser(t, ctx, 30)
	ctx.Req.Form.Set("state", "open")

	// Assume: User 30 has access to two Repos with Issues, one of the Repos being archived.
	repos, _, _ := repo_model.GetUserRepositories(t.Context(), repo_model.SearchRepoOptions{Actor: ctx.Doer})
	assert.Len(t, repos, 3)
	IsArchived := make(map[int64]bool)
	NumIssues := make(map[int64]int)
	for _, repo := range repos {
		IsArchived[repo.ID] = repo.IsArchived
		NumIssues[repo.ID] = repo.NumIssues
	}
	assert.False(t, IsArchived[50])
	assert.Equal(t, 1, NumIssues[50])
	assert.True(t, IsArchived[51])
	assert.Equal(t, 1, NumIssues[51])

	// Act
	Issues(ctx)

	// Assert: One Issue (ID 30) from one Repo (ID 50) is retrieved, while nothing from archived Repo 51 is retrieved
	assert.Equal(t, http.StatusOK, ctx.Resp.WrittenStatus())

	assert.Len(t, ctx.Data["Issues"], 1)
}

func TestIssues(t *testing.T) {
	setting.UI.IssuePagingNum = 1
	assert.NoError(t, unittest.LoadFixtures())

	ctx, _ := contexttest.MockContext(t, "issues")
	contexttest.LoadUser(t, ctx, 2)
	ctx.Req.Form.Set("state", "closed")
	Issues(ctx)
	assert.Equal(t, http.StatusOK, ctx.Resp.WrittenStatus())

	assert.EqualValues(t, true, ctx.Data["IsShowClosed"])
	assert.Len(t, ctx.Data["Issues"], 1)
}

func TestPulls(t *testing.T) {
	setting.UI.IssuePagingNum = 20
	assert.NoError(t, unittest.LoadFixtures())

	ctx, _ := contexttest.MockContext(t, "pulls")
	contexttest.LoadUser(t, ctx, 2)
	ctx.Req.Form.Set("state", "open")
	Pulls(ctx)
	assert.Equal(t, http.StatusOK, ctx.Resp.WrittenStatus())

	assert.Len(t, ctx.Data["Issues"], 5)
}

func TestMilestones(t *testing.T) {
	setting.UI.IssuePagingNum = 1
	assert.NoError(t, unittest.LoadFixtures())

	ctx, _ := contexttest.MockContext(t, "milestones")
	contexttest.LoadUser(t, ctx, 2)
	ctx.SetPathParam("sort", "issues")
	ctx.Req.Form.Set("state", "closed")
	ctx.Req.Form.Set("sort", "furthestduedate")
	Milestones(ctx)
	assert.Equal(t, http.StatusOK, ctx.Resp.WrittenStatus())
	assert.EqualValues(t, map[int64]int64{1: 1}, ctx.Data["Counts"])
	assert.EqualValues(t, true, ctx.Data["IsShowClosed"])
	assert.EqualValues(t, "furthestduedate", ctx.Data["SortType"])
	assert.EqualValues(t, 1, ctx.Data["Total"])
	assert.Len(t, ctx.Data["Milestones"], 1)
	assert.Len(t, ctx.Data["Repos"], 2) // both repo 42 and 1 have milestones and both are owned by user 2
}

func TestMilestonesForSpecificRepo(t *testing.T) {
	setting.UI.IssuePagingNum = 1
	assert.NoError(t, unittest.LoadFixtures())

	ctx, _ := contexttest.MockContext(t, "milestones")
	contexttest.LoadUser(t, ctx, 2)
	ctx.SetPathParam("sort", "issues")
	ctx.SetPathParam("repo", "1")
	ctx.Req.Form.Set("state", "closed")
	ctx.Req.Form.Set("sort", "furthestduedate")
	Milestones(ctx)
	assert.Equal(t, http.StatusOK, ctx.Resp.WrittenStatus())
	assert.EqualValues(t, map[int64]int64{1: 1}, ctx.Data["Counts"])
	assert.EqualValues(t, true, ctx.Data["IsShowClosed"])
	assert.EqualValues(t, "furthestduedate", ctx.Data["SortType"])
	assert.EqualValues(t, 1, ctx.Data["Total"])
	assert.Len(t, ctx.Data["Milestones"], 1)
	assert.Len(t, ctx.Data["Repos"], 2) // both repo 42 and 1 have milestones and both are owned by user 2
}

func TestDashboardPagination(t *testing.T) {
	ctx, _ := contexttest.MockContext(t, "/", contexttest.MockContextOption{Render: templates.PageRenderer()})
	page := context.NewPagerBuilder(ctx).TotalCount(10).PerPageLimit(3).CurPage(1).NavPageNum(3).Build()

	setting.AppSubURL = "/SubPath"
	out, err := ctx.RenderToHTML("base/paginate", map[string]any{"Link": setting.AppSubURL, "Page": page})
	assert.NoError(t, err)
	assert.Contains(t, out, `<a class=" item navigation" href="/SubPath/?page=2">`)

	setting.AppSubURL = ""
	out, err = ctx.RenderToHTML("base/paginate", map[string]any{"Link": setting.AppSubURL, "Page": page})
	assert.NoError(t, err)
	assert.Contains(t, out, `<a class=" item navigation" href="/?page=2">`)
}

// LR-132: the lists of a group show an item only to a member whose team reads its unit. // slithub: BR-IAM-04-001
func TestOrgListsNeedTheUnitOfTheItem(t *testing.T) { // slithub: BR-IAM-04-001
	setting.UI.IssuePagingNum = 20                                                                               // slithub: BR-IAM-04-001
	for i, readable := range []unit.Type{unit.TypeCode, unit.TypeIssues, unit.TypePullRequests, unit.TypeCode} { // slithub: BR-IAM-04-001
		require.NoError(t, unittest.PrepareTestDatabase())                                                                                       // slithub: BR-IAM-04-001
		auditor := i == 3                                                                                                                        // slithub: BR-IAM-04-001
		require.NoError(t, slithub_userclass_model.SetAuditorRow(t.Context(), 4, auditor))                                                       // slithub: BR-IAM-04-001
		_, err := db.GetEngine(t.Context()).Exec("UPDATE team SET authorize = 0 WHERE id = 2")                                                   // slithub: BR-IAM-04-001
		require.NoError(t, err)                                                                                                                  // slithub: BR-IAM-04-001
		_, err = db.GetEngine(t.Context()).Where("team_id = 2").Delete(new(organization.TeamUnit))                                               // slithub: BR-IAM-04-001
		require.NoError(t, err)                                                                                                                  // slithub: BR-IAM-04-001
		require.NoError(t, db.Insert(t.Context(), &organization.TeamUnit{OrgID: 3, TeamID: 2, Type: readable, AccessMode: perm.AccessModeRead})) // slithub: BR-IAM-04-001
		for list, handler := range map[unit.Type]func(*context.Context){unit.TypeIssues: Issues, unit.TypePullRequests: Pulls} {                 // slithub: BR-IAM-04-001
			ctx, _ := contexttest.MockContext(t, "org3/list?state=open")                                                          // slithub: BR-IAM-04-001
			contexttest.LoadUser(t, ctx, 4)                                                                                       // slithub: BR-IAM-04-001
			ctx.SetPathParam("org", "org3")                                                                                       // slithub: BR-IAM-04-001
			ctx.Org = &context.Organization{Organization: unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 3})} // slithub: BR-IAM-04-001
			handler(ctx)                                                                                                          // slithub: BR-IAM-04-001
			require.Equal(t, http.StatusOK, ctx.Resp.WrittenStatus())                                                             // slithub: BR-IAM-04-001
			shown := 0                                                                                                            // slithub: BR-IAM-04-001
			issues, _ := ctx.Data["Issues"].(issues_model.IssueList)                                                              // slithub: BR-IAM-04-001
			stats, _ := ctx.Data["IssueStats"].(*issues_model.IssueStats)                                                         // slithub: BR-IAM-04-001
			require.NotNil(t, stats)                                                                                              // slithub: BR-IAM-04-001
			assert.EqualValues(t, len(issues), stats.OpenCount, "%v list, reads %v: the total agrees", list, readable)            // slithub: BR-IAM-04-001
			for _, issue := range issues {                                                                                        // slithub: BR-IAM-04-001
				if issue.RepoID == 3 { // the private org3/repo3 // slithub: BR-IAM-04-001
					shown++ // slithub: BR-IAM-04-001
				} // slithub: BR-IAM-04-001
			} // slithub: BR-IAM-04-001
			assert.Equal(t, list == readable || auditor, shown == 1, "%v list, reads %v, shown %d", list, readable, shown) // slithub: BR-IAM-04-001
		} // slithub: BR-IAM-04-001
	} // slithub: BR-IAM-04-001
	require.NoError(t, slithub_userclass_model.SetAuditorRow(t.Context(), 4, false)) // slithub: BR-IAM-04-001
} // slithub: BR-IAM-04-001
