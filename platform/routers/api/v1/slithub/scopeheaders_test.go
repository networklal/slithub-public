// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http/httptest"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/services/context"

	"github.com/stretchr/testify/assert"
)

func TestSetScopeHeaders(t *testing.T) {
	w := httptest.NewRecorder()
	ctx := &context.APIContext{Base: &context.Base{Resp: context.WrapResponseWriter(w)}}
	SetScopeHeaders(ctx, auth_model.AccessTokenScope("read:repository,read:user"), []auth_model.AccessTokenScope{auth_model.AccessTokenScopeReadUser})
	assert.Equal(t, "read:repository, read:user", w.Header().Get(HeaderOAuthScopes))
	assert.Equal(t, "read:user", w.Header().Get(HeaderAcceptedOAuthScopes))

	w = httptest.NewRecorder()
	ctx = &context.APIContext{Base: &context.Base{Resp: context.WrapResponseWriter(w)}}
	SetScopeHeaders(ctx, auth_model.AccessTokenScopeAll, []auth_model.AccessTokenScope{auth_model.AccessTokenScopeWriteRepository})
	assert.Equal(t, "all", w.Header().Get(HeaderOAuthScopes))
	assert.Equal(t, "write:repository", w.Header().Get(HeaderAcceptedOAuthScopes))
}
