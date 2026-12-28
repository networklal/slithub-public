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

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestLogRetentionRouteSignedOut (BR-PLANS-06-015): an anonymous GET of /-/log-retention through
// the real web router is refused and sent to the sign-in page.
func TestLogRetentionRouteSignedOut(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	req := httptest.NewRequest(http.MethodGet, "/-/log-retention", nil)
	req = req.WithContext(reqctx.NewRequestContextForTest(t))
	resp := httptest.NewRecorder()
	web.Routes().ServeHTTP(resp, req)
	assert.NotEqual(t, http.StatusOK, resp.Code)
	assert.Equal(t, http.StatusSeeOther, resp.Code)
	assert.Contains(t, resp.Header().Get("Location"), "/user/login")
}
