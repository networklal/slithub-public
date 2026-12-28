// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package explore // slithub: BR-IAM-04-001

import (
	"testing"

	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/json"
	"gitea.dev/modules/setting"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/test"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestX24TopicSearchReadableOnly: contract X24 item 9, web: topics and their counts come only from repositories the
// doer may read (user2/repo1 is public, user2/repo2 private).
func TestX24TopicSearchReadableOnly(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	// a restricted user reads public repositories only where pages do not need sign-in
	defer test.MockVariableValue(&setting.Service.RequireSignInViewStrict, true)()
	for repoID, names := range map[int64][]string{1: {"x24-both"}, 2: {"x24-both", "x24-private"}} {
		for _, name := range names {
			_, err := repo_model.AddTopic(t.Context(), repoID, name)
			require.NoError(t, err)
		}
	}
	for _, c := range []struct {
		uid  int64
		want map[string]int
	}{
		{0, map[string]int{"x24-both": 1}},                   // anonymous
		{5, map[string]int{"x24-both": 1}},                   // stranger
		{29, map[string]int{}},                               // restricted, no access
		{2, map[string]int{"x24-both": 2, "x24-private": 1}}, // reader
		{1, map[string]int{"x24-both": 2, "x24-private": 1}}, // administrator
	} {
		ctx, resp := contexttest.MockContext(t, "GET /explore/topics/search?q=x24")
		if c.uid != 0 {
			contexttest.LoadUser(t, ctx, c.uid)
		}
		TopicSearch(ctx)
		var got struct {
			Topics []*api.TopicResponse `json:"topics"`
		}
		require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &got))
		counts := map[string]int{}
		for _, topic := range got.Topics {
			counts[topic.Name] = topic.RepoCount
		}
		assert.Equal(t, c.want, counts, "user %d", c.uid)
	}
}
