// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package graphql

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"gitea.dev/modules/slithub/registry"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
)

func TestServeBodyCap(t *testing.T) {
	t.Cleanup(func() { registry.Replace(nil) })
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyGraphqlMaxBodyBytes, Value: int64(1024)}})

	ctx, resp := contexttest.MockAPIContext(t, "POST /api/graphql")
	ctx.Req.Body = io.NopCloser(strings.NewReader(strings.Repeat("a", 1025)))
	Serve(ctx)
	assert.Equal(t, http.StatusRequestEntityTooLarge, resp.Code)
	assert.Contains(t, resp.Body.String(), "rule graphql.max_body_bytes")

	q := `{"query":"{ __typename }"}`
	q += strings.Repeat(" ", 100-len(q))
	ctx, resp = contexttest.MockAPIContext(t, "POST /api/graphql")
	ctx.Req.Body = io.NopCloser(strings.NewReader(q))
	Serve(ctx)
	assert.NotEqual(t, http.StatusRequestEntityTooLarge, resp.Code)
}
