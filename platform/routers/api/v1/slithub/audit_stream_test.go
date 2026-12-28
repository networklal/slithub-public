// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"
	"regexp"
	"strconv"
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	stream_model "gitea.dev/models/slithub/stream"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/web"
	"gitea.dev/services/context"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAuditStreamRoutes covers the handler answers; the token scope and GroupVisible gates are the route
// middleware of api.go and are exercised on the lane.
func TestAuditStreamRoutes(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	_, err := db.GetEngine(t.Context()).Where("1=1").Delete(new(stream_model.Receiver))
	require.NoError(t, err)
	admin := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 1})
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})  // owner of org3
	member := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4}) // not an owner of org3
	org3 := unittest.AssertExistsAndLoadBean(t, &organization.Organization{ID: 3})

	call := func(method, path string, doer *user_model.User, org *organization.Organization, id int64, form any, h func(*context.APIContext)) (int, string, http.Header) {
		ctx, resp := contexttest.MockAPIContext(t, method+" "+path)
		ctx.Doer = doer
		ctx.Org = &context.APIOrganization{Organization: org}
		if id != 0 {
			ctx.SetPathParam("id", strconv.FormatInt(id, 10))
		}
		if form != nil {
			web.SetForm(ctx, form)
		}
		h(ctx)
		return resp.Code, resp.Body.String(), resp.Header()
	}

	code, body, _ := call("POST", "/api/v1/admin/audit/streams", admin, nil, 0, &api.SlithubCreateAuditStreamOption{URL: "http://rx.example/a"}, CreateInstanceAuditStream)
	require.Equal(t, http.StatusCreated, code, body)
	var s api.SlithubAuditStream
	require.NoError(t, json.Unmarshal([]byte(body), &s))
	assert.Regexp(t, regexp.MustCompile(`^[0-9a-f]{64}$`), s.Secret)

	code, _, _ = call("POST", "/api/v1/admin/audit/streams", owner, nil, 0, &api.SlithubCreateAuditStreamOption{URL: "http://rx.example/a"}, CreateInstanceAuditStream)
	assert.Equal(t, http.StatusForbidden, code)
	code, _, _ = call("POST", "/api/v1/orgs/org3/audit/streams", member, org3, 0, &api.SlithubCreateAuditStreamOption{URL: "http://rx.example/a"}, CreateOrgAuditStream)
	assert.Equal(t, http.StatusForbidden, code)
	for _, u := range []string{"ftp://x/", "http://u:p@x/"} {
		code, body, _ = call("POST", "/api/v1/admin/audit/streams", admin, nil, 0, &api.SlithubCreateAuditStreamOption{URL: u}, CreateInstanceAuditStream)
		assert.Equal(t, http.StatusUnprocessableEntity, code, u)
		assert.Contains(t, message(t, body), "rule url", u)
	}
	code, body, _ = call("POST", "/api/v1/admin/audit/streams", admin, nil, 0, &api.SlithubCreateAuditStreamOption{URL: "http://x/", Actions: []string{"nope"}}, CreateInstanceAuditStream)
	assert.Equal(t, http.StatusUnprocessableEntity, code)
	assert.Contains(t, message(t, body), "rule actions")

	code, body, _ = call("POST", "/api/v1/orgs/org3/audit/streams", owner, org3, 0, &api.SlithubCreateAuditStreamOption{URL: "http://rx.example/g"}, CreateOrgAuditStream)
	require.Equal(t, http.StatusCreated, code, body)
	var g api.SlithubAuditStream
	require.NoError(t, json.Unmarshal([]byte(body), &g))

	code, _, _ = call("GET", "/api/v1/orgs/org3/audit/streams/x", owner, org3, s.ID, nil, GetOrgAuditStream) // the instance receiver's ID
	assert.Equal(t, http.StatusNotFound, code)
	code, body, h := call("GET", "/api/v1/admin/audit/streams", admin, nil, 0, nil, ListInstanceAuditStreams)
	assert.Equal(t, http.StatusOK, code)
	assert.Equal(t, "1", h.Get("X-Total-Count"))
	assert.NotContains(t, body, s.Secret)
	code, _, _ = call("DELETE", "/api/v1/orgs/org3/audit/streams/x", owner, org3, g.ID, nil, DeleteOrgAuditStream)
	assert.Equal(t, http.StatusNoContent, code)
}
