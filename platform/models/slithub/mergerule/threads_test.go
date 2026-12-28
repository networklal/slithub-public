// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package mergerule_test

import (
	"testing"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	conversation_model "gitea.dev/models/slithub/conversation" // slithub: BR-CR-04-022
	"gitea.dev/models/slithub/mergerule"
	"gitea.dev/modules/slithub/registry"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func codeComment(t *testing.T, c issues_model.Comment) int64 {
	c.IssueID, c.Type = issueID, issues_model.CommentTypeCode
	require.NoError(t, db.Insert(t.Context(), &c))
	return c.ID
}

func open(t *testing.T) int {
	n, err := mergerule.UnresolvedThreads(t.Context(), issueID)
	require.NoError(t, err)
	return n
}

func resolve(t *testing.T, id, by int64) {
	_, err := db.GetEngine(t.Context()).Exec("UPDATE comment SET resolve_doer_id=? WHERE id=?", by, id)
	require.NoError(t, err)
}

func TestUnresolvedThreads(t *testing.T) {
	change(t)
	root := codeComment(t, issues_model.Comment{ReviewID: 90001, TreePath: "a", Line: 1})
	reply := codeComment(t, issues_model.Comment{ReviewID: 90001, TreePath: "a", Line: 1})
	assert.Equal(t, 1, open(t), "a reply joins its thread")
	resolve(t, reply, 2)
	assert.Equal(t, 1, open(t), "a resolved reply alone does not resolve")
	resolve(t, root, 2)
	assert.Zero(t, open(t))

	other := codeComment(t, issues_model.Comment{ReviewID: 90002, TreePath: "a", Line: 1})
	assert.Equal(t, 1, open(t), "a second review on the same line is a second thread")
	resolve(t, other, 2)

	old := codeComment(t, issues_model.Comment{ReviewID: 90001, TreePath: "b", Line: -2, Invalidated: true})
	assert.Equal(t, 1, open(t), "an outdated thread counts")
	resolve(t, old, 2)
	live := codeComment(t, issues_model.Comment{ReviewID: 90001, TreePath: "b", Line: -2})
	assert.Equal(t, 1, open(t), "a resolved outdated thread does not hide a live one")
	resolve(t, live, 2)

	codeComment(t, issues_model.Comment{ReviewID: 90001, TreePath: "c", Line: 0})
	assert.Equal(t, 1, open(t), "a file comment counts")

	pending := &issues_model.Review{Type: issues_model.ReviewTypePending, IssueID: issueID, ReviewerID: 2}
	require.NoError(t, db.Insert(t.Context(), pending))
	codeComment(t, issues_model.Comment{ReviewID: pending.ID, TreePath: "d", Line: 3})
	assert.Equal(t, 1, open(t), "a pending review's comment is not counted")

	timelineThreads(t) // slithub: BR-CR-04-022
}

// timelineThreads adds the timeline threads of the change request to the one open diff thread. // slithub: BR-CR-04-022
func timelineThreads(t *testing.T) { // slithub: BR-CR-04-022
	add := func() *issues_model.Comment { // slithub: BR-CR-04-022
		c := &issues_model.Comment{IssueID: issueID, Type: issues_model.CommentTypeComment, Issue: &issues_model.Issue{ID: issueID, RepoID: 3}} // slithub: BR-CR-04-022
		require.NoError(t, db.Insert(t.Context(), c))                                                                                           // slithub: BR-CR-04-022
		return c                                                                                                                                // slithub: BR-CR-04-022
	} // slithub: BR-CR-04-022
	thread := func() (*issues_model.Comment, *issues_model.Comment) { // slithub: BR-CR-04-022
		root, reply := add(), add()                                                  // slithub: BR-CR-04-022
		require.NoError(t, conversation_model.RecordReply(t.Context(), root, reply)) // slithub: BR-CR-04-022
		return root, reply                                                           // slithub: BR-CR-04-022
	} // slithub: BR-CR-04-022
	drop := func(c *issues_model.Comment) { // slithub: BR-CR-04-022
		_, err := db.DeleteByID[issues_model.Comment](t.Context(), c.ID) // slithub: BR-CR-04-022
		require.NoError(t, err)                                          // slithub: BR-CR-04-022
	} // slithub: BR-CR-04-022
	add()                                                                                 // a comment without a reply // slithub: BR-CR-04-022
	thread()                                                                              // slithub: BR-CR-04-022
	resolved, _ := thread()                                                               // slithub: BR-CR-04-022
	require.NoError(t, conversation_model.SetResolved(t.Context(), resolved.ID, 2, true)) // slithub: BR-CR-04-022
	_, onlyReply := thread()                                                              // slithub: BR-CR-04-022
	drop(onlyReply)                                                                       // slithub: BR-CR-04-022
	orphanRoot, _ := thread()                                                             // slithub: BR-CR-04-022
	drop(orphanRoot)                                                                      // slithub: BR-CR-04-022
	assert.Equal(t, 2, open(t), "one open diff thread and one open timeline thread")      // slithub: BR-CR-04-022
} // slithub: BR-CR-04-022

func TestThreadsBlock(t *testing.T) {
	pr := change(t)
	a := codeComment(t, issues_model.Comment{ReviewID: 90001, TreePath: "a", Line: 1})
	b := codeComment(t, issues_model.Comment{ReviewID: 90001, TreePath: "b", Line: 1})
	block := func() bool {
		_, block, err := mergerule.ThreadsBlock(t.Context(), pr)
		require.NoError(t, err)
		return block
	}
	assert.False(t, block(), "off by default")
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeRepo, ScopeID: 3, Key: registry.KeyMergeThreadsResolved, Value: true}})
	assert.True(t, block())
	resolve(t, a, 2)
	assert.True(t, block(), "the second thread is open")
	resolve(t, a, 0)
	resolve(t, b, 2)
	assert.True(t, block(), "the first thread is open")
	resolve(t, a, 2)
	assert.False(t, block())

	resolve(t, a, 0)
	pr.BaseRepo.Owner, pr.BaseRepo.OwnerID = nil, 999999
	assert.True(t, block(), "a scope error blocks")
}
