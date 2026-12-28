// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub_test

import (
	"net/http"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/unittest"
	apiv1 "gitea.dev/routers/api/v1"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestUserLFSRoutesScope (A-386 item 15, BR-REPO-07-002): an administrator's read:admin token may not set the LFS
// switch of a user, and a token without an admin scope may neither read nor set it.
func TestUserLFSRoutesScope(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	require.NoError(t, db.Insert(t.Context(), &auth_model.TwoFactor{UID: 1})) // the administrator two-factor guard passes
	r := apiv1.Routes()
	readAdmin := newToken(t, 1, auth_model.AccessTokenScopeReadAdmin)
	noAdmin := newToken(t, 1, auth_model.AccessTokenScopeWriteUser)
	for _, c := range []struct{ token, method string }{{readAdmin, "PUT"}, {noAdmin, "GET"}, {noAdmin, "PUT"}} {
		resp := call(t, r, c.token, c.method, "/admin/users/user2/lfs", `{"enabled":false}`)
		assert.Equal(t, http.StatusForbidden, resp.Code, "%s: %s", c.method, resp.Body.String())
		assert.Contains(t, resp.Body.String(), "required scope", c.method)
	}
	assert.Equal(t, http.StatusOK, call(t, r, readAdmin, "GET", "/admin/users/user2/lfs", "").Code, "the route exists")
}
