// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub_test

import (
	"net/http"
	"testing"

	auth_model "gitea.dev/models/auth"
	apiv1 "gitea.dev/routers/api/v1"

	"github.com/stretchr/testify/assert"
)

// the host-key route needs a token with write:repository (BR-REPO-03-029)
func TestMirrorHostKeyTokenScope(t *testing.T) {
	prepareAppRoutes(t)
	r := apiv1.Routes()
	const path = "/repos/user2/repo1/push_mirrors/none/host_key"
	for _, scope := range []auth_model.AccessTokenScope{auth_model.AccessTokenScopeReadRepository, auth_model.AccessTokenScopeWriteUser} {
		assert.Equal(t, http.StatusForbidden, call(t, r, newToken(t, 2, scope), http.MethodPost, path, `{"fingerprint":"x"}`).Code, scope)
	}
	assert.Equal(t, http.StatusNotFound, call(t, r, newToken(t, 2, auth_model.AccessTokenScopeWriteRepository), http.MethodPost, path, `{"fingerprint":"x"}`).Code)
}
