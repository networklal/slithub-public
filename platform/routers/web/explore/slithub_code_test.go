// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package explore

import (
	"testing"

	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	slithub_repodeletion_model "gitea.dev/models/slithub/repodeletion"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCodeAdminPendingOnly (BR-REPO-01-027): an administrator's code search never runs unfiltered. The test indexer
// is the dummy one, which fails every search, so a search that ran leaves CodeIndexerUnavailable set; with only
// pending repositories left, no search runs and the page has no results.
func TestCodeAdminPendingOnly(t *testing.T) {
	unittest.PrepareTestEnv(t)
	defer test.MockVariableValue(&setting.Indexer.RepoIndexerEnabled, true)()
	defer test.MockVariableValue(&setting.Service.Explore.DisableCodePage, false)()

	var ids []int64
	require.NoError(t, db.GetEngine(t.Context()).Table("repository").Cols("id").Find(&ids))
	require.Greater(t, len(ids), 1)
	pend := func(ids []int64) {
		for _, id := range ids {
			require.NoError(t, slithub_repodeletion_model.Insert(t.Context(), &slithub_repodeletion_model.RepoDeletion{RepoID: id, DeletedBy: 2, DeletedUnix: 1, DueUnix: 2}))
		}
	}
	search := func() (searched bool, results any) {
		ctx, _ := contexttest.MockContext(t, "GET /explore/code?q=foo")
		contexttest.LoadUser(t, ctx, 1) // the site administrator
		require.True(t, ctx.Doer.IsAdmin)
		Code(ctx)
		_, searched = ctx.Data["CodeIndexerUnavailable"]
		return searched, ctx.Data["SearchResults"]
	}

	// control: one live repository left, the search runs (and fails on the dummy indexer)
	pend(ids[1:])
	require.NotNil(t, unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: ids[0]}))
	searched, _ := search()
	assert.True(t, searched, "control: the search must run while a live repository exists")

	// only pending repositories: no search, no results
	pend(ids[:1])
	searched, results := search()
	assert.False(t, searched, "the search must not run with an empty ID list")
	assert.Empty(t, results)
}
