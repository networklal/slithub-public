// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	actions_model "gitea.dev/models/actions"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_runner_model "gitea.dev/models/slithub/runner"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/reqctx"
	apiv1 "gitea.dev/routers/api/v1"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestJobStopReasonRoute (BR-PLANS-06-010): the stop_reason route through the real API
// router with real tokens: no token 401, a token without read:repository 403, a user without Actions read on a
// private repository 404, a job of another repository 404, the right caller 200.
func TestJobStopReasonRoute(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	job := unittest.AssertExistsAndLoadBean(t, &actions_model.ActionRunJob{ID: 192})
	require.Equal(t, int64(4), job.RepoID) // repo4 of user5, public, Actions unit on
	require.NoError(t, slithub_runner_model.MarkJobs(t.Context(), []*actions_model.ActionRunJob{job}, "actions.job_timeout_minutes"))

	token := func(uid int64, scope auth_model.AccessTokenScope) string {
		tok := &auth_model.AccessToken{UID: uid, Name: "s10-" + string(scope), Scope: scope}
		require.NoError(t, auth_model.NewAccessToken(t.Context(), tok))
		return tok.Token
	}
	r := apiv1.Routes()
	get := func(tok, path string) int {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		reqCtx, reqDone := context.WithCancel(reqctx.NewRequestContextForTest(t)) // the request ends with ServeHTTP, not with the test
		defer reqDone()
		req = req.WithContext(reqCtx)
		if tok != "" {
			req.Header.Set("Authorization", "token "+tok)
		}
		resp := httptest.NewRecorder()
		r.ServeHTTP(resp, req)
		return resp.Code
	}
	const own = "/repos/user5/repo4/actions/jobs/192/stop_reason"

	assert.Equal(t, http.StatusUnauthorized, get("", own), "no token")
	assert.Equal(t, http.StatusForbidden, get(token(5, auth_model.AccessTokenScopeReadUser), own), "no read:repository")
	readRepo5 := token(5, auth_model.AccessTokenScopeReadRepository)
	assert.Equal(t, http.StatusOK, get(readRepo5, own), "owner with read:repository")
	// org3/repo3 is private; user4 reads its code through team1 (id 2), whose units leave out Actions once the team-wide
	// mode no longer covers every unit; user2 owns org3
	_, err := db.GetEngine(t.Context()).Exec("UPDATE `team` SET authorize = 0 WHERE id = 2")
	require.NoError(t, err)
	privJob := &actions_model.ActionRunJob{RunID: 791, RepoID: 3, OwnerID: 3, Name: "s10-private"}
	require.NoError(t, db.Insert(t.Context(), privJob))
	require.NoError(t, slithub_runner_model.MarkJobs(t.Context(), []*actions_model.ActionRunJob{privJob}, "actions.job_timeout_minutes"))
	priv := "/repos/org3/repo3/actions/jobs/" + strconv.FormatInt(privJob.ID, 10) + "/stop_reason"
	readRepo4 := token(4, auth_model.AccessTokenScopeReadRepository)
	require.Equal(t, http.StatusOK, get(readRepo4, "/repos/org3/repo3"), "user4 reads the repository")
	// user4 knows the repository, so upstream reqRepoReader refuses with 403 (R6: 404 is for a caller who may not
	// know the object); the refusal comes before the job lookup, so a stopped job and a missing one look the same
	assert.Equal(t, http.StatusForbidden, get(readRepo4, priv), "no Actions read on a private repository")
	assert.Equal(t, http.StatusForbidden, get(readRepo4, "/repos/org3/repo3/actions/jobs/999999/stop_reason"), "no Actions read, missing job")
	assert.Equal(t, http.StatusNotFound, get(readRepo5, priv), "no access to a private repository")
	assert.Equal(t, http.StatusOK, get(token(2, auth_model.AccessTokenScopeReadRepository), priv), "org owner")
	// user2/repo1 is user2's own repository; job 192 belongs to repo4
	assert.Equal(t, http.StatusNotFound, get(token(2, auth_model.AccessTokenScopeAll), "/repos/user2/repo1/actions/jobs/192/stop_reason"), "job of another repository")
}
