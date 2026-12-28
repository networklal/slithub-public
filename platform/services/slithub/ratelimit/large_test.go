// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ratelimit // slithub: BR-REPO-02-052

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"gitea.dev/modules/slithub/registry"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLargeRequest(t *testing.T) {
	const threshold, big = 20_000_000, 30_000_000
	for _, c := range []struct {
		method, path string
		length       int64
		want         bool
	}{
		{"POST", "/api/v1/repos/o/r/contents/a.txt", threshold, false},
		{"POST", "/api/v1/repos/o/r/contents/a.txt", threshold + 1, true},
		{"POST", "/api/v1/repos/o/r/contents/a.txt", -1, true},
		{"PUT", "/api/v1/repos/o/r/contents/d/b.txt", big, true},
		{"DELETE", "/api/v1/repos/o/r/contents/a.txt", -1, true},
		{"POST", "/api/v1/repos/o/r/contents", big, true},
		{"GET", "/api/v1/repos/o/r/contents/a.txt", -1, false},
		{"POST", "/api/v1/repos/o/r/issues", big, false},
		{"POST", "/api/v1/repos/o/r/contentsx", big, false},
		{"POST", "/api/v1/repos/o/r/diffpatch", threshold + 1, true},
		{"POST", "/api/v1/repos/o/r/diffpatch", threshold, false},
		{"POST", "/api/v1/repos/o/r/diffpatch", -1, true},
		{"POST", "/api/v1/repos/o/r/diffpatchx", big, false},
		{"POST", "/api/v1/repos/o/r/x/diffpatch", big, false},
		{"POST", "/api/v1/repos/o/r/contents/a%0Ab", big, true},
	} {
		req := httptest.NewRequest(c.method, c.path, http.NoBody)
		req.ContentLength = c.length
		assert.Equal(t, c.want, largeRequest(req, threshold), "%s %s %d", c.method, c.path, c.length)
	}

	t.Cleanup(func() { registry.Replace(nil) })
	row := func(limit int64) []registry.Value {
		return []registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyRatelimitLargeRequestLimit, Value: limit}}
	}
	registry.Replace(row(1))
	_, err := Hit("large_request", "u:x18c")
	require.NoError(t, err)
	_, err = Hit("large_request", "u:x18c")
	re := refused(err)
	require.NotNil(t, re)
	assert.Equal(t, "rate limit: rule ratelimit.large_request: too many requests", re.Error())
	assert.Contains(t, []int{0, http.StatusTooManyRequests}, re.Status)
	_, err = Hit("large_request", "u:x18c-other")
	require.NoError(t, err, "another client")
	registry.Replace(row(0))
	for range 3 {
		_, err = Hit("large_request", "u:x18c")
		require.NoError(t, err, "limit 0 is off")
	}
}
