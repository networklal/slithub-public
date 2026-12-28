// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package linkeditem_test

import (
	"testing"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	repo_model "gitea.dev/models/repo"
	slithub_repodeletion_model "gitea.dev/models/slithub/repodeletion"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/references"
	"gitea.dev/services/slithub/linkeditem"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestForPull(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	pull := unittest.AssertExistsAndLoadBean(t, &issues_model.Issue{ID: 2})
	ref := func(issueID int64, kind issues_model.CommentType, action references.XRefAction) {
		require.NoError(t, db.Insert(ctx, &issues_model.Comment{
			Type: kind, IssueID: issueID, RefRepoID: pull.RepoID, RefIssueID: pull.ID, RefAction: action, RefIsPull: true,
		}))
	}
	ref(1, issues_model.CommentTypeIssueRef, references.XRefActionCloses)
	ref(5, issues_model.CommentTypePullRef, references.XRefActionNone)
	ref(1, issues_model.CommentTypeCommentRef, references.XRefActionNone)   // a second reference to one issue
	ref(4, issues_model.CommentTypeCommentRef, references.XRefActionNone)   // private repository 2
	ref(7, issues_model.CommentTypeIssueRef, references.XRefActionNeutered) // removed reference
	ref(6, issues_model.CommentTypeComment, references.XRefActionNone)      // another type
	ref(11, issues_model.CommentTypeIssueRef, references.XRefActionNone)    // a change request

	ids := func(viewerID int64, keep func(*repo_model.Repository) bool) (out []int64) {
		viewer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: viewerID})
		for _, i := range linkeditem.ForPull(ctx, viewer, pull, keep) {
			out = append(out, i.ID)
		}
		return out
	}
	assert.Equal(t, []int64{1, 5, 4}, ids(2, nil))
	assert.Equal(t, []int64{1, 5}, ids(5, nil), "no access to repository 2")
	assert.Equal(t, []int64{1, 5}, ids(2, func(r *repo_model.Repository) bool { return r.ID != 2 }), "keep false dropped")

	var anonymous []int64
	for _, i := range linkeditem.ForPull(ctx, nil, pull, nil) {
		anonymous = append(anonymous, i.ID)
	}
	assert.Equal(t, []int64{1, 5}, anonymous, "anonymous viewer")

	require.NoError(t, slithub_repodeletion_model.Insert(ctx, &slithub_repodeletion_model.RepoDeletion{RepoID: 2, DeletedBy: 2, DeletedUnix: 1, DueUnix: 2}))
	assert.Equal(t, []int64{1, 5}, ids(2, nil), "pending repository dropped")
	require.NoError(t, slithub_repodeletion_model.Delete(ctx, 2))

	rows := *linkeditem.MaxReferenceRows
	*linkeditem.MaxReferenceRows = 1
	assert.Equal(t, []int64{1}, ids(2, nil), "scan bound")
	*linkeditem.MaxReferenceRows = rows

	old := *linkeditem.MaxLinkedItems
	*linkeditem.MaxLinkedItems = 2
	defer func() { *linkeditem.MaxLinkedItems = old }()
	assert.Equal(t, []int64{1, 5}, ids(2, nil), "cap")
}

func TestClosesOnMerge(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	pr := unittest.AssertExistsAndLoadBean(t, &issues_model.PullRequest{ID: 1})
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	pr.BaseBranch = repo.DefaultBranch
	assert.True(t, linkeditem.ClosesOnMerge(t.Context(), pr))
	pr.BaseBranch = "branch2"
	assert.False(t, linkeditem.ClosesOnMerge(t.Context(), pr))
}
