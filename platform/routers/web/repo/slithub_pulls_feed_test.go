// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repo // slithub: BR-CR-01-021

import (
	"net/http"
	"testing"

	"gitea.dev/models/unittest"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Unit tests run on the dummy issue indexer, which is never available.
func TestSlithubPullsFeedIndexerDown(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx, resp := contexttest.MockContext(t, "user2/repo1/pulls.rss?q=abc")
	contexttest.LoadUser(t, ctx, 2)
	contexttest.LoadRepo(t, ctx, 1)
	SlithubPullsFeedRSS(ctx)
	assert.Equal(t, http.StatusServiceUnavailable, ctx.Resp.WrittenStatus())
	assert.NotContains(t, resp.Body.String(), "<rss")
}
