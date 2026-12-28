// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"
	"testing"

	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
)

func TestAdminForbidden(t *testing.T) {
	ctx, resp := contexttest.MockContext(t, "/-/admin")
	ctx.Req.Header.Set("Accept", "application/json")
	assert.False(t, AdminForbidden(ctx))
	assert.False(t, ctx.Written())
	assert.Empty(t, resp.Body.String())

	ctx, resp = contexttest.MockContext(t, "/-/admin")
	ctx.Req.Header.Set("Accept", "text/html,application/xhtml+xml")
	assert.True(t, AdminForbidden(ctx))
	assert.Equal(t, http.StatusForbidden, resp.Code)
}
