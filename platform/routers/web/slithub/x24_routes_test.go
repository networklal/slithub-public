// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub_test // slithub: BR-ADMIN-08-010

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

// TestX24AvatarByNameNeedsSignIn: contract X24 item 3: where pages need sign-in, the avatar of a private user and of
// a missing name both answer with the sign-in redirect.
func TestX24AvatarByNameNeedsSignIn(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	get := func(name string) (int, string) {
		req := httptest.NewRequest(http.MethodGet, "/user/avatar/"+name+"/32", nil)
		req = req.WithContext(reqctx.NewRequestContextForTest(t))
		resp := httptest.NewRecorder()
		web.Routes().ServeHTTP(resp, req) // the routes read the setting when they are built
		return resp.Code, resp.Header().Get("Location")
	}
	t.Run("refused", func(t *testing.T) {
		defer test.MockVariableValue(&setting.Service.RequireSignInViewStrict, true)()
		for _, name := range []string{"user31", "x24-missing"} {
			code, location := get(name)
			assert.Equal(t, http.StatusSeeOther, code, name)
			assert.Contains(t, location, "/user/login", name)
		}
	})
	t.Run("allowed", func(t *testing.T) {
		defer test.MockVariableValue(&setting.Service.RequireSignInViewStrict, false)()
		code, location := get("user2")
		assert.Equal(t, http.StatusSeeOther, code)
		assert.NotContains(t, location, "/user/login")
	})
}
