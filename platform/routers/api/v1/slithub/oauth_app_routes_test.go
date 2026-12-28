// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub_test

import (
	"net/http"
	"strconv"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/slithub/registry"
	apiv1 "gitea.dev/routers/api/v1"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestOAuthAppScopesRoutes (contract S20, BR-API-04-009): the scope-list routes
// refuse a token without the user scope of the method, and a site administrator without two-factor who changes the
// list of an instance-wide application is refused by the administrator two-factor guard; the owner passes.
func TestOAuthAppScopesRoutes(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	r := apiv1.Routes()
	const body = `{"scopes":["read:user"]}`

	own := "/user/applications/oauth2/2/scopes" // fixture app 2 belongs to user 2
	resp := call(t, r, newToken(t, 2, auth_model.AccessTokenScopeReadRepository), "GET", own, "")
	assert.Equal(t, http.StatusForbidden, resp.Code, "GET without read:user: %s", resp.Body.String())
	resp = call(t, r, newToken(t, 2, auth_model.AccessTokenScopeReadUser), "PUT", own, body)
	assert.Equal(t, http.StatusForbidden, resp.Code, "PUT without write:user: %s", resp.Body.String())
	resp = call(t, r, newToken(t, 2, auth_model.AccessTokenScopeWriteUser), "PUT", own, body)
	assert.Equal(t, http.StatusOK, resp.Code, "owner PUT: %s", resp.Body.String())

	app, err := auth_model.CreateOAuth2Application(t.Context(), auth_model.CreateOAuth2ApplicationOptions{
		Name: "s20-instance", UserID: 0, RedirectURIs: []string{"https://rx.invalid/cb"},
	})
	require.NoError(t, err)
	instance := "/user/applications/oauth2/" + strconv.FormatInt(app.ID, 10) + "/scopes"
	admin := newToken(t, 1, auth_model.AccessTokenScopeWriteUser) // user 1: site administrator without two-factor
	resp = call(t, r, admin, "PUT", instance, body)
	assert.Equal(t, http.StatusForbidden, resp.Code, "admin PUT without two-factor: %s", resp.Body.String())
	assert.Equal(t, "two_factor", resp.Header().Get("X-Slithub-Auth-Required"))
	resp = call(t, r, admin, "PUT", instance, `{"scopes":[]}`)
	assert.Equal(t, http.StatusForbidden, resp.Code, "admin clear without two-factor: %s", resp.Body.String())

	require.NoError(t, db.Insert(t.Context(), &auth_model.TwoFactor{UID: 1, Secret: "s20-test"}))
	resp = call(t, r, admin, "PUT", instance, body)
	assert.Equal(t, http.StatusOK, resp.Code, "admin PUT with two-factor: %s", resp.Body.String())
}
