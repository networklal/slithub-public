// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub_test

import (
	"net/http"
	"strings"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/slithub/registry"
	apiv1 "gitea.dev/routers/api/v1"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCredentialRoutesNeedAdmin (contract S22 6(b)): the four check points of the inventory routes through the real
// router. User 1 is the site administrator, user 2 is not.
func TestCredentialRoutesNeedAdmin(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	// the F6 administrator guard needs a second factor of the administrator
	require.NoError(t, db.Insert(t.Context(), &auth_model.TwoFactor{UID: 1, Secret: "s22-test"}))
	r := apiv1.Routes()
	nonAdmin := newToken(t, 2, auth_model.AccessTokenScopeWriteAdmin)
	readAdmin := newToken(t, 1, auth_model.AccessTokenScopeReadAdmin)
	writeAdmin := newToken(t, 1, auth_model.AccessTokenScopeWriteAdmin)

	reads := []string{"/admin/credentials?type=access_token", "/admin/credentials/counts", "/admin/credentials/export"}
	writes := [][3]string{
		{"DELETE", "/admin/credentials/access_token/999999", ""},
		{"POST", "/admin/credentials/bulk_delete", `{}`},
	}
	for _, p := range reads {
		assert.Equal(t, http.StatusForbidden, call(t, r, nonAdmin, "GET", p, "").Code, p)
		resp := call(t, r, readAdmin, "GET", p, "")
		assert.Equal(t, http.StatusOK, resp.Code, "%s: %s", p, resp.Body.String())
	}
	resp := call(t, r, readAdmin, "GET", "/admin/credentials?type=access_token", "")
	assert.NotEmpty(t, resp.Header().Get("X-Total-Count"))
	resp = call(t, r, readAdmin, "GET", "/admin/credentials/export", "")
	assert.True(t, strings.HasPrefix(resp.Body.String(), "type,credential_id,owner,"), resp.Body.String())
	assert.Equal(t, http.StatusUnprocessableEntity, call(t, r, readAdmin, "GET", "/admin/credentials", "").Code, "type is required")
	for _, c := range writes {
		assert.Equal(t, http.StatusForbidden, call(t, r, nonAdmin, c[0], c[1], c[2]).Code, c[1])
		assert.Equal(t, http.StatusForbidden, call(t, r, readAdmin, c[0], c[1], c[2]).Code, c[1])
	}
	assert.Equal(t, http.StatusNotFound, call(t, r, writeAdmin, "DELETE", "/admin/credentials/access_token/999999", "").Code)
	resp = call(t, r, writeAdmin, "POST", "/admin/credentials/bulk_delete", `{}`)
	assert.Equal(t, http.StatusUnprocessableEntity, resp.Code)
	assert.Contains(t, resp.Body.String(), "owner: rule required")
}
