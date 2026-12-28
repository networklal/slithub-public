// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestPutGitHookStrict (BR-ADMIN-03-011): an unknown field in the body is 422 rule format; a non-administrator gets 403 before the body is decoded.
func TestPutGitHookStrict(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	for _, c := range []struct {
		uid  int64
		code int
		text string
	}{{1, http.StatusUnprocessableEntity, "body: rule format"}, {2, http.StatusForbidden, "site admin"}} {
		ctx, resp := contexttest.MockAPIContext(t, "PUT /api/v1/admin/git_hooks/pre-receive/x")
		ctx.Req.Body = io.NopCloser(strings.NewReader(`{"content": "x", "mode": "enforce", "extra": 1}`))
		ctx.Doer = unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: c.uid})
		ctx.SetPathParam("type", "pre-receive")
		ctx.SetPathParam("name", "x")
		PutGitHook(ctx)
		assert.Equal(t, c.code, resp.Code, "user %d", c.uid)
		assert.Contains(t, resp.Body.String(), c.text, "user %d", c.uid)
	}
}
