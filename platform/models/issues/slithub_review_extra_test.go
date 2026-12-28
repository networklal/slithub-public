// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package issues_test // slithub: BR-CR-03-010

import (
	"context"
	"testing"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMarkConversationTx(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	comment := &issues_model.Comment{Type: issues_model.CommentTypeCode, IssueID: 3, PosterID: 1, TreePath: "a", Line: 1}
	require.NoError(t, db.Insert(t.Context(), comment))

	rename := func(from, to string) {
		_, err := db.GetEngine(context.Background()).Exec("ALTER TABLE " + from + " RENAME TO " + to)
		require.NoError(t, err)
	}
	rename("slithub_review_comment", "slithub_review_comment_away")
	t.Cleanup(func() { rename("slithub_review_comment_away", "slithub_review_comment") })

	require.Error(t, issues_model.MarkConversation(t.Context(), comment, doer, true))
	stored := unittest.AssertExistsAndLoadBean(t, &issues_model.Comment{ID: comment.ID})
	assert.Zero(t, stored.ResolveDoerID, "the resolver is not stored without the time")
}
