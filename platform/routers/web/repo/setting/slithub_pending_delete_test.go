// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package setting

import (
	"net/http"
	"testing"

	repo_model "gitea.dev/models/repo"
	slithub_repodeletion_model "gitea.dev/models/slithub/repodeletion"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/web"
	"gitea.dev/services/contexttest"
	"gitea.dev/services/forms"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSettingsPostDeletePendingNeedsPurgeFlag (BR-REPO-01-027, H2): a stale first-delete form (action=delete without
// purge=1) posted to a repository that is pending deletion since is refused; the repository and its row stay.
func TestSettingsPostDeletePendingNeedsPurgeFlag(t *testing.T) {
	unittest.PrepareTestEnv(t)
	require.NoError(t, slithub_repodeletion_model.Insert(t.Context(), &slithub_repodeletion_model.RepoDeletion{RepoID: 1, DeletedBy: 2, DeletedUnix: 1, DueUnix: 2}))

	ctx, resp := contexttest.MockContext(t, "POST /user2/repo1/settings")
	contexttest.LoadUser(t, ctx, 2)
	contexttest.LoadRepo(t, ctx, 1)
	ctx.Data["SlithubPendingDeletion"] = true
	web.SetForm(ctx, &forms.RepoSettingForm{RepoName: "user2/repo1"})

	handleSettingsPostDelete(ctx)

	assert.Equal(t, http.StatusBadRequest, resp.Code)
	assert.Contains(t, resp.Body.String(), "slithub.repo_deletion.page_title")
	unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	pending, err := slithub_repodeletion_model.IsPending(t.Context(), 1)
	require.NoError(t, err)
	assert.True(t, pending)
}
