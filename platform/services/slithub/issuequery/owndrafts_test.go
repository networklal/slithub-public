// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package issuequery

import (
	"testing"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHideOwnDrafts(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	mine := unittest.AssertExistsAndLoadBean(t, &issues_model.Issue{ID: 2}) // change requests 2 and 3 of user 1
	other := unittest.AssertExistsAndLoadBean(t, &issues_model.Issue{ID: 3})
	for _, i := range []*issues_model.Issue{mine, other} {
		_, err := db.GetEngine(t.Context()).ID(i.ID).Cols("name").Update(&issues_model.Issue{Title: "WIP: draft"})
		require.NoError(t, err)
	}
	_, q := Parse("")
	assert.False(t, q.Active())
	q.HideOwnDrafts(mine.PosterID)
	require.True(t, q.Active())

	visible := func(doerID, issueID int64) bool {
		_, q := Parse("")
		q.HideOwnDrafts(doerID)
		cond, err := q.Cond(t.Context(), nil, View{Kind: Pulls})
		require.NoError(t, err)
		ok, err := db.GetEngine(t.Context()).Table("issue").Where(cond).And("issue.id=?", issueID).Exist()
		require.NoError(t, err)
		return ok
	}
	assert.False(t, visible(mine.PosterID, mine.ID))
	assert.True(t, visible(mine.PosterID+1000, mine.ID), "another user's draft stays")
	assert.True(t, visible(mine.PosterID, 11), "the doer's change request that is no draft stays")
	// the Pulls view lists no issue, so the issue case reads the condition itself
	ok, err := db.GetEngine(t.Context()).Table("issue").Where(NotOwnDraft(mine.PosterID)).And("issue.id=?", 1).Exist()
	require.NoError(t, err)
	assert.True(t, ok, "an issue stays")
}
