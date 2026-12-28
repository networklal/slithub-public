// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	slithub_repodeletion_model "gitea.dev/models/slithub/repodeletion"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/reqctx"
	"gitea.dev/routers/web"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestDeletedRepoRoutesSignedOut (BR-ORG-03-005): an anonymous POST to the administrator restore
// and purge routes through the real web router is refused and the row stays pending.
func TestDeletedRepoRoutesSignedOut(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	require.NoError(t, slithub_repodeletion_model.Insert(t.Context(), &slithub_repodeletion_model.RepoDeletion{RepoID: 3, DeletedBy: 2, DeletedUnix: 1, DueUnix: 2}))
	for _, path := range []string{"/-/admin/repos/deleted/restore", "/-/admin/repos/deleted/purge"} {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(url.Values{"repo_id": {"3"}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req = req.WithContext(reqctx.NewRequestContextForTest(t))
		resp := httptest.NewRecorder()
		web.Routes().ServeHTTP(resp, req)
		assert.Equal(t, http.StatusSeeOther, resp.Code, path)
		assert.Contains(t, resp.Header().Get("Location"), "/user/login", path)
		ok, err := slithub_repodeletion_model.IsPending(t.Context(), 3)
		require.NoError(t, err)
		assert.True(t, ok, path)
	}
}
