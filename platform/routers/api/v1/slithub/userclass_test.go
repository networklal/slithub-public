// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub_test

import (
	"context"
	"net/http"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_userclass_model "gitea.dev/models/slithub/userclass"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	apiv1 "gitea.dev/routers/api/v1"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestUserClassAPI (contract S27 R-A): GET and PUT /admin/users/{username}/class through the real router.
func TestUserClassAPI(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	_, err := db.GetEngine(t.Context()).Where("1=1").Delete(new(slithub_userclass_model.UserClass))
	require.NoError(t, err)
	// the F6 administrator guard needs a second factor of the administrator
	require.NoError(t, db.Insert(t.Context(), &auth_model.TwoFactor{UID: 1, Secret: "s27-test"})) // secret-scan:fixture (dummy)
	r := apiv1.Routes()
	readAdmin := newToken(t, 1, auth_model.AccessTokenScopeReadAdmin)
	writeAdmin := newToken(t, 1, auth_model.AccessTokenScopeWriteAdmin)
	nonAdmin := newToken(t, 2, auth_model.AccessTokenScopeWriteAdmin)

	resp := call(t, r, readAdmin, "GET", "/admin/users/user4/class", "")
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	assert.JSONEq(t, `{"username":"user4","class":"internal","external_by_source":false}`, resp.Body.String())

	assert.Equal(t, http.StatusForbidden, call(t, r, readAdmin, "PUT", "/admin/users/user4/class", `{"class":"auditor"}`).Code)
	assert.Equal(t, http.StatusForbidden, call(t, r, nonAdmin, "GET", "/admin/users/user4/class", "").Code)
	assert.Equal(t, http.StatusNotFound, call(t, r, readAdmin, "GET", "/admin/users/nobody-s27/class", "").Code)

	resp = call(t, r, writeAdmin, "PUT", "/admin/users/user4/class", `{"class":"auditor"}`)
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	assert.JSONEq(t, `{"username":"user4","class":"auditor","external_by_source":false}`, resp.Body.String())

	resp = call(t, r, writeAdmin, "PUT", "/admin/users/user4/class", `{"class":"boss"}`)
	assert.Equal(t, http.StatusUnprocessableEntity, resp.Code)
	assert.Contains(t, resp.Body.String(), "class must be one of internal, external, auditor")
	resp = call(t, r, writeAdmin, "PUT", "/admin/users/user1/class", `{"class":"auditor"}`)
	assert.Equal(t, http.StatusUnprocessableEntity, resp.Code)
	assert.Contains(t, resp.Body.String(), "a site administrator cannot be an auditor")

	resp = call(t, r, writeAdmin, "PUT", "/admin/users/user4/class", `{"class":"internal"}`)
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	assert.False(t, unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4}).IsRestricted)
}

// TestAuditorPublicOnlyTokenGets404 (X11-10): the class guard answers after the token checks, so a public-only token of
// an auditor learns nothing about a private repository (404); a full token gets the auditor refusal (403).
func TestAuditorPublicOnlyTokenGets404(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	require.NoError(t, slithub_userclass_model.SetAuditorRow(t.Context(), 4, true))
	t.Cleanup(func() { _, _ = slithub_userclass_model.DeleteRow(context.Background(), 4) })
	r := apiv1.Routes()
	publicOnly := newToken(t, 4, "public-only,write:issue,read:repository")
	full := newToken(t, 4, "write:issue,read:repository")

	assert.Equal(t, http.StatusNotFound, call(t, r, publicOnly, "POST", "/repos/user2/repo2/issues", `{"title":"x"}`).Code)
	resp := call(t, r, full, "POST", "/repos/user2/repo2/issues", `{"title":"x"}`)
	assert.Equal(t, http.StatusForbidden, resp.Code)
	assert.Contains(t, resp.Body.String(), "auditors have read-only access to this repository")
}
