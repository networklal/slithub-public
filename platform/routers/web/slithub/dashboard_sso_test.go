// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"context"
	"testing"

	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	slithub_ssoenforce_model "gitea.dev/models/slithub/ssoenforce"
	"gitea.dev/models/unittest"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestDashboardSSOGate (A-386 item 2): a repository of an organisation that enforces SSO, which the session has not
// passed, is absent from a new mode's rows and count and from the language list, beside one of an owner without it.
// Repository 1 belongs to user2, repository 3 to organisation 3, of which user2 is an owner.
func TestDashboardSSOGate(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	_, err := db.GetEngine(t.Context()).Where("1=1").Delete(new(repo_model.Star))
	require.NoError(t, err)
	_, err = db.GetEngine(t.Context()).Where("1=1").Delete(new(repo_model.LanguageStat))
	require.NoError(t, err)
	for repoID, language := range map[int64]string{1: "Go", 3: "Rust"} {
		require.NoError(t, db.Insert(t.Context(), &repo_model.Star{UID: 2, RepoID: repoID}))
		require.NoError(t, db.Insert(t.Context(), &repo_model.LanguageStat{RepoID: repoID, Language: language, IsPrimary: true}))
	}

	starred := func() ([]int64, int64, []string) {
		ctx, _ := contexttest.MockContext(t, "GET /repo/search?mode=starred")
		contexttest.LoadUser(t, ctx, 2)
		opts := repo_model.SearchRepoOptions{ListOptions: db.ListOptions{Page: 1, PageSize: 10}, Actor: ctx.Doer, OwnerID: 2, Private: true}
		require.True(t, DashboardSearch(ctx, &opts, "starred"))
		repos, count, err := repo_model.SearchRepository(ctx, opts)
		require.NoError(t, err)
		ids := []int64{}
		for _, r := range repos {
			ids = append(ids, r.ID)
		}
		return ids, count, DashboardLanguages(ctx, ctx.Doer)
	}

	ids, count, languages := starred()
	assert.ElementsMatch(t, []int64{1, 3}, ids)
	assert.EqualValues(t, 2, count)
	assert.Equal(t, []string{"Go", "Rust"}, languages)

	require.NoError(t, slithub_ssoenforce_model.InsertEnforcement(t.Context(), 3, 1))
	slithub_ssoenforce_model.ResetCache()
	t.Cleanup(func() {
		_ = slithub_ssoenforce_model.DeleteEnforcement(context.Background(), 3)
		slithub_ssoenforce_model.ResetCache()
	})
	ids, count, languages = starred()
	assert.Equal(t, []int64{1}, ids)
	assert.EqualValues(t, 1, count)
	assert.Equal(t, []string{"Go"}, languages)
}
