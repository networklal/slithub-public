// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"context"
	"net/http"
	"testing"

	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	slithub_ssoenforce_model "gitea.dev/models/slithub/ssoenforce"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/json"
	"gitea.dev/modules/session"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/services/contexttest"
	slithub_switcher "gitea.dev/services/slithub/switcher"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSwitcherSSOFilter(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	const org3 = int64(3)
	for _, id := range []int64{1, 3, 5} { // user2/repo1 and org3/repo3, org3/repo5 starred by user2
		if exist, _ := db.GetEngine(t.Context()).Where("uid = 2 AND repo_id = ?", id).Exist(new(repo_model.Star)); !exist {
			require.NoError(t, db.Insert(t.Context(), &repo_model.Star{UID: 2, RepoID: id}))
		}
	}
	call := func(query string) slithub_switcher.Result {
		ctx, resp := contexttest.MockContext(t, "GET /-/switcher?"+query)
		contexttest.LoadUser(t, ctx, 2)
		Switcher(ctx)
		require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
		var res slithub_switcher.Result
		require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &res))
		return res
	}
	has := func(es []slithub_switcher.Entry, full string) bool {
		for _, e := range es {
			if e.FullName == full {
				return true
			}
		}
		return false
	}

	slithub_ssoenforce_model.ResetCache()
	res := call("ids=1,3,5")
	assert.True(t, has(res.Frequent, "org3/repo3"), "nothing is hidden while no unit enforces")
	assert.True(t, has(res.Starred, "org3/repo3"))
	assert.True(t, has(res.Yours, "org3/repo3"))

	require.NoError(t, slithub_ssoenforce_model.InsertEnforcement(t.Context(), org3, 1))
	slithub_ssoenforce_model.ResetCache()
	t.Cleanup(func() {
		_ = slithub_ssoenforce_model.DeleteEnforcement(context.Background(), org3)
		slithub_ssoenforce_model.ResetCache()
	})
	for _, query := range []string{"ids=1,3,5", "q=repo&ids=1,3,5"} {
		res = call(query)
		for name, section := range map[string][]slithub_switcher.Entry{"frequent": res.Frequent, "starred": res.Starred, "yours": res.Yours} {
			assert.False(t, has(section, "org3/repo3") || has(section, "org3/repo5"), "%s of %q names a repository of the enforcing organisation", name, query)
		}
		assert.True(t, has(res.Frequent, "user2/repo1"), "another owner's repository stays in frequent")
		assert.True(t, has(res.Starred, "user2/repo1"), "another owner's repository stays in starred")
		assert.True(t, has(res.Yours, "user2/repo1"), "another owner's repository stays in yours")
	}
}

// TestSwitcherTwoFactorOverdue: a session whose instance-required second factor is overdue gets no access on any
// repository page, so the switcher names no project (H1). The session key must be set explicitly to false.
func TestSwitcherTwoFactorOverdue(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	for _, id := range []int64{1, 3, 5} {
		if exist, _ := db.GetEngine(t.Context()).Where("uid = 2 AND repo_id = ?", id).Exist(new(repo_model.Star)); !exist {
			require.NoError(t, db.Insert(t.Context(), &repo_model.Star{UID: 2, RepoID: id}))
		}
	}
	registry.Replace([]registry.Value{
		{ScopeKind: registry.ScopeInstance, Key: registry.KeyAuthTwofactorRequired, Value: registry.TwofactorAll},
		{ScopeKind: registry.ScopeInstance, Key: registry.KeyAuthTwofactorGraceHours, Value: int64(0)},
	})
	t.Cleanup(func() { registry.Replace(nil) })

	call := func(hasTwoFactor bool, query string) slithub_switcher.Result {
		sess := session.NewMockMemStore("switcher2fa")
		require.NoError(t, sess.Set(session.KeyUserHasTwoFactorAuth, hasTwoFactor))
		ctx, resp := contexttest.MockContext(t, "GET /-/switcher?"+query, contexttest.MockContextOption{SessionStore: sess})
		contexttest.LoadUser(t, ctx, 2)
		Switcher(ctx)
		require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
		var res slithub_switcher.Result
		require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &res))
		return res
	}
	has := func(es []slithub_switcher.Entry, full string) bool {
		for _, e := range es {
			if e.FullName == full {
				return true
			}
		}
		return false
	}
	for _, query := range []string{"ids=1,3,5", "q=repo&ids=1,3,5"} {
		res := call(false, query)
		assert.Empty(t, res.Frequent, query)
		assert.Empty(t, res.Starred, query)
		assert.Empty(t, res.Yours, query)

		res = call(true, query)
		assert.True(t, has(res.Frequent, "user2/repo1"), "frequent of %q with the second factor", query)
		assert.True(t, has(res.Starred, "user2/repo1"), "starred of %q with the second factor", query)
		assert.True(t, has(res.Yours, "user2/repo1"), "yours of %q with the second factor", query)
	}
}

func TestSwitcherQueryTooLong(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	long := make([]byte, 101)
	for i := range long {
		long[i] = 'a'
	}
	ctx, resp := contexttest.MockContext(t, "GET /-/switcher?q="+string(long))
	contexttest.LoadUser(t, ctx, 2)
	Switcher(ctx)
	assert.Equal(t, http.StatusBadRequest, resp.Code)
	assert.Contains(t, resp.Body.String(), "switcher: rule query_length: the query is longer than 100 characters")
}
