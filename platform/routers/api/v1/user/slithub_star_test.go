// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package user

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"

	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	slithub_repodeletion_model "gitea.dev/models/slithub/repodeletion"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/reqctx"
	"gitea.dev/modules/translation"
	"gitea.dev/modules/web/middleware"
	api_context "gitea.dev/services/context"
	"gitea.dev/services/contexttest"

	"github.com/go-chi/chi/v5"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestStarredTotalSkipsPending (H6): X-Total-Count of the starred lists follows the listed repositories, not the stored
// num_stars, once a starred repository is pending deletion.
func TestStarredTotalSkipsPending(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	require.NoError(t, db.Insert(ctx, &repo_model.Star{UID: 5, RepoID: 1}))
	require.NoError(t, db.Insert(ctx, &repo_model.Star{UID: 5, RepoID: 4}))
	_, err := db.GetEngine(ctx).ID(5).Cols("num_stars").Update(&user_model.User{NumStars: 2})
	require.NoError(t, err)
	require.NoError(t, slithub_repodeletion_model.Insert(ctx, &slithub_repodeletion_model.RepoDeletion{RepoID: 1, DeletedBy: 2, DeletedUnix: 1, DueUnix: 2}))
	user5 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
	require.Equal(t, 2, user5.NumStars)

	mine, resp := contexttest.MockAPIContext(t, "GET /api/v1/user/starred")
	mine.Doer = user5
	GetMyStarredRepos(mine)
	assert.Equal(t, "1", resp.Header().Get("X-Total-Count"))

	other, resp := contexttest.MockAPIContext(t, "GET /api/v1/users/user5/starred")
	other.Doer, other.ContextUser = user5, user5
	GetStarredRepos(other)
	assert.Equal(t, "1", resp.Header().Get("X-Total-Count"), strconv.Itoa(resp.Code))
}

// TestStarredTotalFollowsList (BR-REPO-01-027, X18b Y-10): X-Total-Count counts the repositories the viewer is shown, and
// a failing list answers once. Fixture: user2 stars repository 2 (private) and 4 (public).
func TestStarredTotalFollowsList(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	user2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	user4 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})

	// (i) another viewer is shown the public star only
	ctx, resp := contexttest.MockAPIContext(t, "GET /api/v1/users/user2/starred")
	ctx.Doer, ctx.ContextUser = user4, user2
	GetStarredRepos(ctx)
	assert.Equal(t, "1", resp.Header().Get("X-Total-Count"))
	var list []map[string]any
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &list))
	assert.Len(t, list, 1)

	// (ii) the starrer sees both (control)
	ctx, resp = contexttest.MockAPIContext(t, "GET /api/v1/user/starred")
	ctx.Doer = user2
	GetMyStarredRepos(ctx)
	assert.Equal(t, "2", resp.Header().Get("X-Total-Count"))

	// (iii) a public-only token sees the public one
	ctx, resp = contexttest.MockAPIContext(t, "GET /api/v1/user/starred")
	ctx.Doer, ctx.PublicOnly = user2, true
	GetMyStarredRepos(ctx)
	assert.Equal(t, "1", resp.Header().Get("X-Total-Count"))

	// (iv) a list error ends the answer: one status 500 and one JSON object, no second write
	cctx, cancel := context.WithCancel(reqctx.NewRequestContextForTest(t))
	cancel()
	require.ErrorIs(t, cctx.Err(), context.Canceled)
	u, err := url.Parse("/api/v1/user/starred")
	require.NoError(t, err)
	req := (&http.Request{Method: "GET", URL: u, Form: u.Query(), Header: http.Header{}}).WithContext(cctx)
	rec := httptest.NewRecorder()
	base := api_context.NewBaseContext(rec, req)
	base.Data = middleware.GetContextData(req.Context())
	base.Locale = &translation.MockLocale{}
	actx := &api_context.APIContext{Base: base, Repo: &api_context.Repository{}}
	actx.SetContextValue(chi.RouteCtxKey, chi.NewRouteContext())
	actx.Doer = user2
	GetMyStarredRepos(actx)
	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	var body map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body), rec.Body.String())
}
