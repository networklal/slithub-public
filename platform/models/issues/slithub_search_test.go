// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package issues_test // slithub: BR-SEARCH-01-030

import (
	"testing"

	issues_model "gitea.dev/models/issues"
	_ "gitea.dev/models/pull"         // the queued table
	_ "gitea.dev/models/slithub/apps" // the app table
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/optional"
	slithub_issuequery "gitea.dev/services/slithub/issuequery" // slithub: BR-SEARCH-01-030

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSlithubCondStats: the condition of every qualifier is valid in the time sum, which joins the issue table only,
// and covers only the matching issues (W18-SEARCH01b amendment 3).
func TestSlithubCondStats(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	user2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	for _, text := range []string{
		"is:open", "is:closed", "is:merged", "is:locked", "is:queued", "is:archived", "is:public", "is:internal",
		"is:private", "is:issue", "type:pr", "state:open", "archived:false", "issue1 in:title,body,comments",
		"user:user2", "org:org3", "repo:user2/repo1", "author:user2", "author:app/nosuch", "assignee:user1", "assignee:*",
		"mentions:@me", "commenter:user2", "involves:user2", "team:org3/team1", "draft:true", "draft:false", "review:none",
		"review:required", "review:approved", "review:changes_requested", "reviewed-by:user2",
		"user-review-requested:@me", "review-involves:@me", "created:>2000-01-01", "updated:*..2100-01-01",
		"closed:2000-01-01..*", "merged:<2100-01-01",
	} {
		words, q := slithub_issuequery.Parse(text)
		require.True(t, q.Active(), "%s %s", text, words)
		base := &issues_model.IssuesOptions{RepoIDs: []int64{1}}
		cond, err := q.Cond(ctx, user2, slithub_issuequery.View{RepoID: 1, OneRepo: true, Base: base})
		require.NoError(t, err, text)
		opts := &issues_model.IssuesOptions{RepoIDs: []int64{1}, SlithubCond: cond}

		got, err := issues_model.GetIssueTotalTrackedTime(ctx, opts, optional.None[bool]())
		require.NoError(t, err, text)
		ids, _, err := issues_model.IssueIDs(ctx, opts.Copy())
		require.NoError(t, err, text)
		var want int64
		if len(ids) > 0 {
			want, err = issues_model.GetIssueTotalTrackedTime(ctx, &issues_model.IssuesOptions{RepoIDs: []int64{1}, IssueIDs: ids}, optional.None[bool]())
			require.NoError(t, err, text)
		}
		assert.Equal(t, want, got, text)

		stats, err := issues_model.GetIssueStats(ctx, opts)
		require.NoError(t, err, text)
		count, err := issues_model.CountIssues(ctx, opts.Copy())
		require.NoError(t, err, text)
		assert.Equal(t, int64(len(ids)), count, text)
		assert.Equal(t, count, stats.OpenCount+stats.ClosedCount, text)
	}
}
