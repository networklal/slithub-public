// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub_test // slithub: BR-MIG-01-007

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"gitea.dev/models/unittest"
	"gitea.dev/modules/reqctx"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	"gitea.dev/routers/web"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestImportGithubRoutesSignedOut: the real router refuses an anonymous request on both routes.
func TestImportGithubRoutesSignedOut(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	exchanges := 0
	host := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { exchanges++ }))
	defer host.Close()
	defer test.MockVariableValue(&setting.Migrations.SlithubGithubOAuthURL, host.URL)()
	defer test.MockVariableValue(&setting.Migrations.SlithubGithubOAuthClientID, "cid")()
	defer test.MockVariableValue(&setting.Migrations.SlithubGithubOAuthClientSecret, "dummy")()
	for _, path := range []string{"/repo/migrate/github/authorize?org=3", "/repo/migrate/github/callback?code=c&state=s"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req = req.WithContext(reqctx.NewRequestContextForTest(t))
		resp := httptest.NewRecorder()
		web.Routes().ServeHTTP(resp, req)
		assert.Equal(t, http.StatusSeeOther, resp.Code, path)
		assert.Contains(t, resp.Header().Get("Location"), "/user/login", path)
	}
	assert.Zero(t, exchanges)
}
