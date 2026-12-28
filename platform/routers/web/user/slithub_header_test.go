// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package user

import (
	"testing"

	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	slithub_repodeletion_model "gitea.dev/models/slithub/repodeletion"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	shared_user "gitea.dev/routers/web/shared/user"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestProfileHeaderStarCountSkipsPending (N1): the star badge of header.tmpl reads ctx.Data["SlithubStarCount"], which
// excludes a starred repository that is pending deletion, not the stored num_stars.
func TestProfileHeaderStarCountSkipsPending(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	dbCtx := t.Context()
	require.NoError(t, db.Insert(dbCtx, &repo_model.Star{UID: 5, RepoID: 1}))
	require.NoError(t, db.Insert(dbCtx, &repo_model.Star{UID: 5, RepoID: 4}))
	_, err := db.GetEngine(dbCtx).ID(5).Cols("num_stars").Update(&user_model.User{NumStars: 2})
	require.NoError(t, err)
	require.NoError(t, slithub_repodeletion_model.Insert(dbCtx, &slithub_repodeletion_model.RepoDeletion{RepoID: 1, DeletedBy: 2, DeletedUnix: 1, DueUnix: 2}))
	user5 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
	require.Equal(t, 2, user5.NumStars)

	ctx, _ := contexttest.MockContext(t, "user5")
	ctx.ContextUser = user5
	_, err = shared_user.RenderUserOrgHeader(ctx)
	require.NoError(t, err)
	assert.EqualValues(t, 1, ctx.Data["SlithubStarCount"])
}
