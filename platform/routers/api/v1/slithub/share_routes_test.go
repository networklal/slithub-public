// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub_test

import (
	"net/http"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_share "gitea.dev/models/slithub/share"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/json"
	apiv1 "gitea.dev/routers/api/v1"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestShareListsPaged (X12-40, BR-ORG-02-027, R6): the received and shared-by lists take page and limit and answer
// X-Total-Count and Link.
func TestShareListsPaged(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	for _, target := range []int64{6, 7, 17} {
		require.NoError(t, db.Insert(t.Context(), &slithub_share.Share{Kind: slithub_share.KindGroup, TargetID: target, GroupID: 3, MaxRole: "guest"}))
	}
	for _, group := range []int64{6, 17} {
		require.NoError(t, db.Insert(t.Context(), &slithub_share.Share{Kind: slithub_share.KindGroup, TargetID: 3, GroupID: group, MaxRole: "guest"}))
	}
	tok := newToken(t, 2, auth_model.AccessTokenScopeReadOrganization)
	r := apiv1.Routes()
	items := func(body []byte) int {
		var res []map[string]any
		require.NoError(t, json.Unmarshal(body, &res))
		return len(res)
	}

	resp := call(t, r, tok, http.MethodGet, "/orgs/org3/shares?direction=received&limit=2", "")
	require.Equal(t, http.StatusOK, resp.Code)
	assert.Equal(t, 2, items(resp.Body.Bytes()))
	assert.Equal(t, "3", resp.Header().Get("X-Total-Count"))
	assert.Contains(t, resp.Header().Get("Link"), `rel="next"`)

	resp = call(t, r, tok, http.MethodGet, "/orgs/org3/shares?direction=received&limit=2&page=2", "")
	require.Equal(t, http.StatusOK, resp.Code)
	assert.Equal(t, 1, items(resp.Body.Bytes()))

	resp = call(t, r, tok, http.MethodGet, "/orgs/org3/shares?limit=1", "")
	require.Equal(t, http.StatusOK, resp.Code)
	assert.Equal(t, 1, items(resp.Body.Bytes()))
	assert.Equal(t, "2", resp.Header().Get("X-Total-Count"))
}
