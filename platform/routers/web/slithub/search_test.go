// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"

	"gitea.dev/models/auth"
	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	repo_model "gitea.dev/models/repo"
	slithub_ssoenforce_model "gitea.dev/models/slithub/ssoenforce"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	issue_indexer "gitea.dev/modules/indexer/issues"
	"gitea.dev/modules/session"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/templates"
	"gitea.dev/modules/test"
	web_context "gitea.dev/services/context"
	"gitea.dev/services/contexttest"
	slithub_search "gitea.dev/services/slithub/search"
	slithub_ssoenforce "gitea.dev/services/slithub/ssoenforce"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// useIssueIndexer gives the issue types their database indexer.
func useIssueIndexer(t *testing.T) {
	setting.LoadQueueSettings()
	t.Cleanup(test.MockVariableValue(&setting.Indexer.IssueType, "db"))
	issue_indexer.InitIssueIndexer(true)
}

func searchView(t *testing.T, uid int64, sess session.Store, query string) (*web_context.Context, int, string) {
	ctx, resp := contexttest.MockContext(t, "GET /-/search?"+query, contexttest.MockContextOption{SessionStore: sess, Render: templates.PageRenderer()})
	contexttest.LoadUser(t, ctx, uid)
	Search(ctx)
	if status := ctx.Resp.WrittenStatus(); status != 0 {
		return ctx, status, resp.Body.String()
	}
	return ctx, resp.Code, resp.Body.String()
}

func searchStatus(t *testing.T, uid int64, sess session.Store, query string) int {
	_, status, _ := searchView(t, uid, sess, query)
	return status
}

func searchTitles(ctx *web_context.Context) (out []string) {
	items, _ := ctx.Data["Items"].([]slithub_search.Item)
	for _, i := range items {
		out = append(out, i.Title)
	}
	return out
}

// TestSearchScopeGate (SA-38, SSO branch): a session without SSO keys reaches no scope of an enforcing owner.
func TestSearchScopeGate(t *testing.T) {
	unittest.PrepareTestEnv(t)
	useIssueIndexer(t)
	ctx := t.Context()
	slithub_ssoenforce_model.ResetCache()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	member := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	_, err := db.GetEngine(ctx).Exec("INSERT INTO login_source (type, name, is_active, is_sync_enabled, cfg, created_unix, updated_unix) VALUES (?, ?, ?, ?, ?, 0, 0)",
		auth.SAML, "w18-search", true, false, `{"OrgID":3}`)
	require.NoError(t, err)
	var src int64
	_, err = db.GetEngine(ctx).Table("login_source").Where("name = ?", "w18-search").Cols("id").Get(&src)
	require.NoError(t, err)
	require.NoError(t, db.Insert(ctx, &user_model.ExternalLoginUser{ExternalID: "w18", UserID: member.ID, LoginSourceID: src}))
	sess := session.NewMockMemStore("searchgate")
	scopes := []string{fmt.Sprintf("search=a&scope=repo:%d", repo.ID), "search=a&scope=group:3"}
	for _, q := range scopes {
		assert.Equal(t, http.StatusOK, searchStatus(t, member.ID, sess, q), q)
	}
	_, err = db.GetEngine(ctx).In("id", 1, 3).Cols("description").NoAutoTime().Update(&repo_model.Repository{Description: "zzgate"})
	require.NoError(t, err)
	listed := func(s session.Store) []string {
		view, status, _ := searchView(t, member.ID, s, "search=zzgate&type=repositories")
		require.Equal(t, http.StatusOK, status)
		return searchTitles(view)
	}
	assert.ElementsMatch(t, []string{"user2/repo1", "org3/repo3"}, listed(sess), "control")
	require.NoError(t, slithub_ssoenforce_model.InsertEnforcement(ctx, 3, 1))
	slithub_ssoenforce_model.ResetCache()
	t.Cleanup(func() {
		_ = slithub_ssoenforce_model.DeleteEnforcement(context.Background(), 3)
		slithub_ssoenforce_model.ResetCache()
	})
	for _, q := range append(scopes, "search=a&scope=repo:999999999") {
		assert.Equal(t, http.StatusNotFound, searchStatus(t, member.ID, sess, q), q)
	}
	assert.Equal(t, []string{"user2/repo1"}, listed(sess))
	require.NoError(t, slithub_ssoenforce.BeginSSO(ctx, sess, member, src, time.Time{}))
	for _, q := range scopes {
		assert.Equal(t, http.StatusOK, searchStatus(t, member.ID, sess, q), q)
	}
	assert.ElementsMatch(t, []string{"user2/repo1", "org3/repo3"}, listed(sess))
	assert.Equal(t, []string{"user2/repo1"}, listed(session.NewMockMemStore("otherbrowser")), "SSO of another browser does not count")
}

// TestSearchTwoFactorOverdue (SA-40): an overdue session opens no scope and runs no type.
func TestSearchTwoFactorOverdue(t *testing.T) {
	unittest.PrepareTestEnv(t)
	useIssueIndexer(t)
	registry.Replace([]registry.Value{
		{ScopeKind: registry.ScopeInstance, Key: registry.KeyAuthTwofactorRequired, Value: registry.TwofactorAll},
		{ScopeKind: registry.ScopeInstance, Key: registry.KeyAuthTwofactorGraceHours, Value: int64(0)},
	})
	t.Cleanup(func() { registry.Replace(nil) })
	sess := session.NewMockMemStore("search2fa")
	require.NoError(t, sess.Set(session.KeyUserHasTwoFactorAuth, true))
	assert.Equal(t, http.StatusOK, searchStatus(t, 2, sess, "search=repo1&scope=repo:1"))
	require.NoError(t, sess.Set(session.KeyUserHasTwoFactorAuth, false))
	assert.Equal(t, http.StatusNotFound, searchStatus(t, 2, sess, "search=repo1&scope=repo:1"))
	instance := func(hasTwoFactor bool) ([]string, int64) {
		require.NoError(t, sess.Set(session.KeyUserHasTwoFactorAuth, hasTwoFactor))
		view, status, _ := searchView(t, 2, sess, "search=repo1")
		require.Equal(t, http.StatusOK, status)
		var total int64
		for _, tab := range view.Data["Tabs"].([]searchLink) {
			total += tab.Count
		}
		return searchTitles(view), total
	}
	items, total := instance(true)
	assert.NotEmpty(t, items, "control")
	assert.Positive(t, total, "control")
	items, total = instance(false)
	assert.Empty(t, items)
	assert.Zero(t, total)
}

// TestSearchSortControl (BR-SEARCH-01-020).
func TestSearchSortControl(t *testing.T) {
	unittest.PrepareTestEnv(t)
	useIssueIndexer(t)
	view := func(query string) (map[string]searchLink, string) {
		c, status, body := searchView(t, 2, session.NewMockMemStore("sort"), query)
		require.Equal(t, http.StatusOK, status, query)
		out := map[string]searchLink{}
		links, _ := c.Data["Sorts"].([]searchLink)
		for _, l := range links {
			out[l.Key] = l
		}
		return out, body
	}
	const q = "search=repo+sort%3Astars&type=repositories&language=Go"
	sorts, body := view(q)
	assert.Contains(t, body, "slithub-search-sort")
	newest := sorts["repo.issues.filter_sort.latest"].URL
	for _, part := range []string{"sort=newest", "language=Go", "type=repositories"} {
		assert.Contains(t, newest, part)
	}
	assert.NotContains(t, newest, "sort%3A")
	assert.True(t, sorts["repo.issues.filter_sort.moststars"].Active)

	for _, query := range []string{"search=repo&type=topics", "search=sort%3Astars&type=repositories", "search=a+sort%3Astars&type=repositories"} {
		sorts, body = view(query)
		assert.Empty(t, sorts, query)
		assert.NotContains(t, body, "slithub-search-sort", query)
	}

	defer test.MockVariableValue(&setting.Repository.DisableStars, true)()
	sorts, _ = view(q)
	assert.NotEmpty(t, sorts)
	assert.NotContains(t, sorts, "repo.issues.filter_sort.moststars")
	assert.NotContains(t, sorts, "repo.issues.filter_sort.feweststars")
	assert.True(t, sorts["repo.issues.filter_sort.recentupdate"].Active) // the refused token leaves the default
}

// TestResultTextEscaped (SEC-27).
func TestResultTextEscaped(t *testing.T) {
	unittest.PrepareTestEnv(t)
	useIssueIndexer(t)
	require.NoError(t, db.Insert(t.Context(), &issues_model.Comment{Type: issues_model.CommentTypeComment, IssueID: 1, PosterID: 2, Content: "<b>zzesc</b>"}))
	_, status, body := searchView(t, 2, session.NewMockMemStore("escape"), "search=zzesc&scope=repo:1&type=comments")
	require.Equal(t, http.StatusOK, status)
	assert.Contains(t, body, "&lt;b&gt;zzesc&lt;/b&gt;")
	assert.NotContains(t, body, "<b>zzesc")
}

// TestSearchCleanText (A-414 13): NUL and invalid UTF-8 leave the text and the language before they are bound.
func TestSearchCleanText(t *testing.T) {
	unittest.PrepareTestEnv(t)
	useIssueIndexer(t)
	view, status, _ := searchView(t, 2, session.NewMockMemStore("clean"), "search=re%00po%ff1&type=repositories&language=%00%ff")
	require.Equal(t, http.StatusOK, status)
	assert.Contains(t, searchTitles(view), "user2/repo1")
}

// TestSearchHugePage: a page number past every result is an empty page.
func TestSearchHugePage(t *testing.T) {
	unittest.PrepareTestEnv(t)
	useIssueIndexer(t)
	view, status, _ := searchView(t, 2, session.NewMockMemStore("hugepage"), "search=repo1&scope=repo:1&type=code&page=99999999999999999999")
	require.Equal(t, http.StatusOK, status)
	assert.Empty(t, searchTitles(view))
}

// TestSearchSubgroupName (contract 4.2): the scope bar shows the group's full path.
func TestSearchSubgroupName(t *testing.T) {
	unittest.PrepareTestEnv(t)
	useIssueIndexer(t)
	grouptree.Replace([]grouptree.Node{{OrgID: 3, ParentID: 99, Segment: "sub", Depth: 1}}, map[int64]string{99: "rootg"}, nil)
	t.Cleanup(func() { grouptree.Replace(nil, nil, nil) })
	view, status, _ := searchView(t, 2, session.NewMockMemStore("subgroup"), "search=zz&scope=group:3")
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, "rootg/sub", view.Data["ScopeName"])
}
