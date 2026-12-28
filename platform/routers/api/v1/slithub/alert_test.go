// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"
	"testing"

	"gitea.dev/models/db"
	obs_model "gitea.dev/models/slithub/obs"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
	api "gitea.dev/modules/structs"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestListAlertsRoute(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	_, err := db.GetEngine(t.Context()).Where("1=1").Delete(new(obs_model.Alert))
	require.NoError(t, err)
	require.NoError(t, obs_model.InsertAlert(t.Context(), &obs_model.Alert{Rule: "disk_low", State: obs_model.StateFiring, Threshold: 7, FiredUnix: 1, LastSeenUnix: 1}))
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	user := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	call := func(path string, doer *user_model.User) (int, string, http.Header) {
		ctx, resp := contexttest.MockAPIContext(t, "GET "+path)
		ctx.Doer = doer
		ListAlerts(ctx)
		return resp.Code, resp.Body.String(), resp.Header()
	}
	code, body, h := call("/api/v1/admin/alerts?state=firing", admin)
	require.Equal(t, http.StatusOK, code, body)
	var rows []api.SlithubAlert
	require.NoError(t, json.Unmarshal([]byte(body), &rows))
	require.Len(t, rows, 1)
	assert.Equal(t, "disk_low", rows[0].Rule)
	assert.EqualValues(t, 7, rows[0].Threshold)
	assert.Nil(t, rows[0].ResolvedAt)
	assert.Equal(t, "1", h.Get("X-Total-Count"))
	code, body, _ = call("/api/v1/admin/alerts?state=nope", admin)
	assert.Equal(t, http.StatusUnprocessableEntity, code)
	assert.Contains(t, body, "rule state: state is firing or resolved")
	code, _, _ = call("/api/v1/admin/alerts", user)
	assert.Equal(t, http.StatusNotFound, code)
}
