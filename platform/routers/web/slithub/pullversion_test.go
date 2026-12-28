// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"
	"testing"

	pv_model "gitea.dev/models/slithub/pullversion"
	"gitea.dev/models/unittest"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPullVersionCompare(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	const pullID = 1 // fixture pull_request 1: repo 1, index 2
	for _, h := range []string{"aaaa", "bbbb"} {
		require.NoError(t, pv_model.Insert(t.Context(), &pv_model.Version{RepoID: 1, PullID: pullID, HeadSHA: h, MergeBaseSHA: "mb"}))
	}
	run := func(index, query string) *http.Response {
		ctx, resp := contexttest.MockContext(t, "user2/repo1/pulls/"+index+"/versions?"+query)
		contexttest.LoadRepo(t, ctx, 1)
		ctx.SetPathParam("index", index)
		PullVersionCompare(ctx)
		return resp.Result()
	}
	got := run("2", "from=1&to=2")
	assert.Equal(t, http.StatusSeeOther, got.StatusCode)
	assert.Equal(t, "/user2/repo1/pulls/2/files/aaaa..bbbb", got.Header.Get("Location"))
	assert.Equal(t, http.StatusNotFound, run("2", "from=1&to=9").StatusCode, "unknown version")
	assert.Equal(t, http.StatusNotFound, run("2", "").StatusCode, "missing numbers")
	assert.Equal(t, http.StatusNotFound, run("999", "from=1&to=2").StatusCode, "unknown request")
}
