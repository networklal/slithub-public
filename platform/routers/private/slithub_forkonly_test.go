// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package private // slithub: BR-CR-07-001

import (
	"testing"

	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/private"
	pull_service "gitea.dev/services/pull"
	slithub_forkonly "gitea.dev/services/slithub/forkonly"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// user4 is not a member of user2/repo1 (public), so it reads the code and cannot write it; user2 owns it. // slithub: BR-CR-07-001
func TestPreReceiveForProtectedNeedsFork(t *testing.T) { // slithub: BR-CR-07-001
	require.NoError(t, unittest.PrepareTestDatabase())                                                                                       // slithub: BR-CR-07-001
	rule := &git_model.ProtectedBranch{RepoID: 1, RuleName: "mas*"}                                                                          // slithub: BR-CR-07-001
	require.NoError(t, db.Insert(t.Context(), rule))                                                                                         // slithub: BR-CR-07-001
	own := &issues_model.PullRequest{ID: 2}                                                                                                  // slithub: BR-CR-07-001
	_, err := db.GetEngine(t.Context()).ID(own.ID).Cols("head_repo_id", "base_repo_id", "head_branch", "base_branch", "flow", "has_merged"). // slithub: BR-CR-07-001
																			Update(&issues_model.PullRequest{HeadRepoID: 1, BaseRepoID: 1, HeadBranch: "user4/mine", BaseBranch: "master", Flow: issues_model.PullRequestFlowAGit}) // slithub: BR-CR-07-001
	require.NoError(t, err) // slithub: BR-CR-07-001

	for _, c := range []struct { // slithub: BR-CR-07-001
		name, ref, topic string // slithub: BR-CR-07-001
		uid              int64  // slithub: BR-CR-07-001
		refused          bool   // slithub: BR-CR-07-001
	}{ // slithub: BR-CR-07-001
		{"reader, new request", "refs/for/master", "new", 4, true},                    // slithub: BR-CR-07-001
		{"reader, topic in the path", "refs/for/master/new", "", 4, true},             // slithub: BR-CR-07-001
		{"reader, path wins over the option", "refs/for/master/new", "mine", 4, true}, // slithub: BR-CR-07-001
		{"reader, update by option", "refs/for/master", "mine", 4, false},             // slithub: BR-CR-07-001
		{"reader, update by path", "refs/for/master/mine", "", 4, false},              // slithub: BR-CR-07-001
		{"reader, update with the prefix", "refs/for/master", "user4/mine", 4, false}, // slithub: BR-CR-07-001
		{"reader, unprotected target", "refs/for/branch2", "new", 4, false},           // slithub: BR-CR-07-001
		{"writer", "refs/for/master", "new", 2, false},                                // slithub: BR-CR-07-001
	} { // slithub: BR-CR-07-001
		ctx, resp, closeRepo := wikiPushCtxFor(t, false, "user2", "repo1", c.uid) // slithub: BR-CR-07-001
		ctx.opts.GitPushOptions = private.GitPushOptions{"topic": c.topic}        // slithub: BR-CR-07-001
		preReceiveFor(ctx, git.RefName(c.ref))                                    // slithub: BR-CR-07-001
		assert.Equal(t, c.refused, ctx.Written(), "%s: %s", c.name, resp.Body)    // slithub: BR-CR-07-001
		if c.refused {                                                            // slithub: BR-CR-07-001
			assert.Contains(t, resp.Body.String(), "mas*", c.name) // slithub: BR-CR-07-001
			assert.Contains(t, resp.Body.String(), "fork", c.name) // slithub: BR-CR-07-001
		} // slithub: BR-CR-07-001
		closeRepo() // slithub: BR-CR-07-001
	} // slithub: BR-CR-07-001

	// the same rule on a change of target: a reader's request from an open branch cannot be moved onto master // slithub: BR-CR-07-001
	_, err = db.GetEngine(t.Context()).ID(own.ID).Cols("base_branch").Update(&issues_model.PullRequest{BaseBranch: "branch2"}) // slithub: BR-CR-07-001
	require.NoError(t, err)                                                                                                    // slithub: BR-CR-07-001
	pr := unittest.AssertExistsAndLoadBean(t, &issues_model.PullRequest{ID: own.ID})                                           // slithub: BR-CR-07-001
	require.NoError(t, pr.LoadIssue(t.Context()))                                                                              // slithub: BR-CR-07-001
	pr.Issue.IsClosed = false                                                                                                  // slithub: BR-CR-07-001
	reader := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})                                                     // slithub: BR-CR-07-001
	writer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})                                                     // slithub: BR-CR-07-001
	require.NoError(t, slithub_forkonly.CheckRetarget(t.Context(), pr, writer, "master"))                                      // slithub: BR-CR-07-001
	err = pull_service.ChangeTargetBranch(t.Context(), pr, reader, "master")                                                   // slithub: BR-CR-07-001
	require.ErrorContains(t, err, "from a fork")                                                                               // slithub: BR-CR-07-001
	unittest.AssertExistsAndLoadBean(t, &issues_model.PullRequest{ID: own.ID, BaseBranch: "branch2"})                          // slithub: BR-CR-07-001
} // slithub: BR-CR-07-001
