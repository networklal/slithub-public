// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"gitea.dev/models/unittest"
	"gitea.dev/modules/reqctx"
	"gitea.dev/routers/web"
	slithub_web "gitea.dev/routers/web/slithub"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSSHHostKeysRouteSignedOut (BR-ADMIN-08-005, X9-02): an anonymous GET of /-/admin/ssh-host-keys through the real
// web router is sent to the sign-in page.
func TestSSHHostKeysRouteSignedOut(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	req := httptest.NewRequest(http.MethodGet, "/-/admin/ssh-host-keys", nil)
	req = req.WithContext(reqctx.NewRequestContextForTest(t))
	resp := httptest.NewRecorder()
	web.Routes().ServeHTTP(resp, req)
	assert.Equal(t, http.StatusSeeOther, resp.Code)
	assert.Contains(t, resp.Header().Get("Location"), "/user/login")
}

// TestSSHHostKeysAdminOnlyNotFound (BR-ADMIN-08-005, X9-02): the kept guard answers 404 without a doer and to a
// non-administrator, and lets an administrator through to the page.
func TestSSHHostKeysAdminOnlyNotFound(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())

	ctx, resp := contexttest.MockContext(t, "GET /-/admin/ssh-host-keys")
	slithub_web.AdminOnlyNotFound(ctx)
	assert.Equal(t, http.StatusNotFound, resp.Code, "no doer")

	ctx, resp = contexttest.MockContext(t, "GET /-/admin/ssh-host-keys")
	contexttest.LoadUser(t, ctx, 2)
	slithub_web.AdminOnlyNotFound(ctx)
	assert.Equal(t, http.StatusNotFound, resp.Code, "non-administrator")

	ctx, resp = contexttest.MockContext(t, "GET /-/admin/ssh-host-keys")
	contexttest.LoadUser(t, ctx, 1)
	slithub_web.AdminOnlyNotFound(ctx)
	require.False(t, ctx.Written(), "administrator")
	slithub_web.SSHHostKeys(ctx)
	assert.Equal(t, http.StatusOK, resp.Code)
}
