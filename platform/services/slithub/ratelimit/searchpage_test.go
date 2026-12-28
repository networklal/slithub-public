// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ratelimit

import (
	"net/http"
	"testing"
	"time"

	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
)

// TestSearchPageCounted (BR-PLANS-06-007): the results page, its HEAD and a subgroup's code search count as search.
func TestSearchPageCounted(t *testing.T) {
	advance := fixed(t, map[string]any{"ratelimit.search_anon_limit": int64(1)})
	get := func(request string) (int, string) {
		ctx, resp := contexttest.MockContext(t, request)
		WebMiddleware(ctx)
		return ctx.Resp.WrittenStatus(), resp.Body.String()
	}
	status, _ := get("GET /-/search?search=ab")
	assert.Zero(t, status)
	status, body := get("HEAD /-/search?search=ab")
	assert.Equal(t, http.StatusTooManyRequests, status)
	assert.Contains(t, body, "ratelimit.search_anon")

	advance(2 * time.Minute)
	grouptree.Replace([]grouptree.Node{{OrgID: 2, ParentID: 1, Segment: "g2", Depth: 1}}, map[int64]string{1: "g1"}, nil)
	t.Cleanup(func() { grouptree.Replace(nil, nil, nil) })
	status, _ = get("GET /g1/g2/r/search")
	assert.Zero(t, status)
	status, body = get("GET /g1/g2/r/search")
	assert.Equal(t, http.StatusTooManyRequests, status)
	assert.Contains(t, body, "ratelimit.search_anon")
}
