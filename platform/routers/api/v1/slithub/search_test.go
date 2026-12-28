// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"
	"testing"

	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
)

func TestRequireExploreSignIn(t *testing.T) {
	call := func(on, signed bool) (int, string) {
		defer test.MockVariableValue(&setting.Service.Explore.RequireSigninView, on)()
		ctx, resp := contexttest.MockAPIContext(t, "GET /api/v1/repos/search")
		ctx.IsSigned = signed
		RequireExploreSignIn(ctx)
		return resp.Code, resp.Body.String()
	}
	code, body := call(true, false)
	assert.Equal(t, http.StatusUnauthorized, code)
	assert.Contains(t, body, "you must be signed in to search")

	code, body = call(true, true)
	assert.Equal(t, http.StatusOK, code, body)
	assert.Empty(t, body)

	code, body = call(false, false)
	assert.Equal(t, http.StatusOK, code, body)
	assert.Empty(t, body)
}
