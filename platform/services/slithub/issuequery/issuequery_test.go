// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package issuequery

import (
	"slices"
	"testing"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/organization"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParse(t *testing.T) {
	rest, q := Parse("fix Review-Requested:@me  bug team-review-requested:Org3/Team2 review-requested: review-requested:bob")
	assert.Equal(t, "fix bug review-requested:", rest)
	assert.Equal(t, []string{"@me", "bob"}, q.users)
	assert.Equal(t, []teamRef{{"org3", "team2"}}, q.teams)
	assert.True(t, q.Active())

	rest, q = Parse("team-review-requested:noslash team-review-requested:/x plain")
	assert.Equal(t, "team-review-requested:noslash team-review-requested:/x plain", rest)
	assert.False(t, q.Active())
}

// fixture: user 2 is asked directly on issue 2 and through team 2 (org 3) on issue 3; issue 11 is user 1's own.
func setup(t *testing.T) (org3team string) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	_, err := db.GetEngine(ctx).In("issue_id", []int64{2, 3, 11, 12}).Delete(new(issues_model.Review))
	require.NoError(t, err)
	for _, r := range []*issues_model.Review{
		{Type: issues_model.ReviewTypeRequest, ReviewerID: 2, IssueID: 2},
		{Type: issues_model.ReviewTypeRequest, ReviewerTeamID: 2, IssueID: 3},
	} {
		require.NoError(t, db.Insert(ctx, r))
	}
	team, err := organization.GetTeamByID(ctx, 2)
	require.NoError(t, err)
	return "org3/" + team.LowerName
}

func TestIssueIDs(t *testing.T) {
	teamRef := setup(t)
	ctx := t.Context()
	user2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	user5 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
	run := func(doer *user_model.User, text string) []int64 {
		_, q := Parse(text)
		ids, active, err := q.IssueIDs(ctx, doer, 1)
		require.NoError(t, err)
		assert.True(t, active, text)
		require.NotNil(t, ids, text)
		slices.Sort(ids)
		return ids
	}

	assert.Equal(t, []int64{2, 3}, run(user2, "review-requested:@me"))
	assert.Equal(t, []int64{2, 3}, run(user2, "review-requested:user2"))
	// a named user who is not the doer: that user's direct requests, never the doer's (A-349)
	assert.Equal(t, []int64{2}, run(user5, "review-requested:user2"))
	assert.Equal(t, []int64{}, run(user5, "review-requested:@me"))
	assert.Equal(t, []int64{3}, run(user2, "team-review-requested:"+teamRef))
	assert.Equal(t, []int64{3}, run(user2, "review-requested:@me team-review-requested:"+teamRef))
	assert.Equal(t, []int64{}, run(user2, "review-requested:user5 team-review-requested:"+teamRef))

	assert.Equal(t, []int64{}, run(user2, "review-requested:nosuchuser"))
	assert.Equal(t, []int64{}, run(user2, "team-review-requested:org3/nosuchteam"))
	assert.Equal(t, []int64{}, run(user2, "team-review-requested:nosuchorg/x"))
	assert.Equal(t, []int64{}, run(nil, "review-requested:@me"))

	_, q := Parse("plain words")
	ids, active, err := q.IssueIDs(ctx, user2, 1)
	require.NoError(t, err)
	assert.False(t, active)
	assert.Nil(t, ids)
}

func TestApply(t *testing.T) {
	teamRef := setup(t)
	ctx := t.Context()
	user2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})

	// an inactive query returns its input untouched, an empty keyword result with its empty stats included
	empty := &issues_model.IssueStats{}
	opts := &issues_model.IssuesOptions{}
	_, q := Parse("words only")
	ids, stats, err := Apply(ctx, q, user2, 1, true, []int64{}, empty, opts)
	require.NoError(t, err)
	assert.Equal(t, []int64{}, ids)
	assert.Same(t, empty, stats)
	assert.Nil(t, opts.IssueIDs)

	// a qualifier only: the set, nil stats so the base counts over it, statsOpts set
	_, q = Parse("review-requested:@me")
	ids, stats, err = Apply(ctx, q, user2, 1, false, nil, nil, opts)
	require.NoError(t, err)
	slices.Sort(ids)
	assert.Equal(t, []int64{2, 3}, ids)
	assert.Nil(t, stats)
	assert.Equal(t, ids, opts.IssueIDs)

	// with words: intersect with the keyword hits
	ids, _, err = Apply(ctx, q, user2, 1, true, []int64{3, 11}, nil, opts)
	require.NoError(t, err)
	assert.Equal(t, []int64{3}, ids)

	// an empty result is a non-nil slice with empty stats
	_, q = Parse("team-review-requested:org3/nosuch")
	ids, stats, err = Apply(ctx, q, user2, 1, false, nil, nil, opts)
	require.NoError(t, err)
	assert.NotNil(t, ids)
	assert.Empty(t, ids)
	assert.Equal(t, &issues_model.IssueStats{}, stats)
	_ = teamRef

	// the keyword order is the relevance order and survives the intersection
	_, q = Parse("review-requested:@me")
	ids, _, err = Apply(ctx, q, user2, 1, true, []int64{3, 11, 2}, nil, opts)
	require.NoError(t, err)
	assert.Equal(t, []int64{3, 2}, ids)

	// only new qualifiers: active, but Apply has nothing to add and IssueIDs reads no set
	_, q = Parse("is:closed")
	require.True(t, q.Active())
	opts = &issues_model.IssuesOptions{}
	ids, stats, err = Apply(ctx, q, user2, 1, true, []int64{3}, nil, opts)
	require.NoError(t, err)
	assert.Equal(t, []int64{3}, ids)
	assert.Nil(t, stats)
	assert.Nil(t, opts.IssueIDs)
	ids, active, err := q.IssueIDs(ctx, user2, 1)
	require.NoError(t, err)
	assert.False(t, active)
	assert.Nil(t, ids)
}

func TestParseQualifierCap(t *testing.T) {
	kw := ""
	for range maxQualifiers + 3 {
		kw += " review-requested:bob"
	}
	rest, q := Parse(kw)
	assert.Len(t, q.users, maxQualifiers)
	assert.Equal(t, "review-requested:bob review-requested:bob review-requested:bob", rest)
}
