// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package pull // slithub: BR-CR-04-020

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/queue"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSlithubApprovalsAfterPush (A-421 finding 29): a push whose diff cannot be compared, a push that sets an
// approved file back to the base content and an unreadable protection rule all withdraw the approval; a clean
// rebase keeps it. PR 2 of the fixtures is branch2 into master of repository 1.
func TestSlithubApprovalsAfterPush(t *testing.T) {
	unittest.PrepareTestEnv(t)
	t.Cleanup(func() { unittest.PrepareTestEnv(t) }) // the refs moved below are read by later tests
	ctx := t.Context()
	t.Cleanup(func() { registry.Replace(nil) }) // A-88
	cfg, err := setting.GetQueueSettings(setting.CfgProvider, "pr_patch_checker")
	require.NoError(t, err)
	q, err := queue.NewWorkerPoolQueueWithContext(ctx, "pr_patch_checker", cfg, func(...string) []string { return nil }, true)
	require.NoError(t, err)
	defer test.MockVariableValue(&prPatchCheckerQueue, q)()

	repoDir := filepath.Join(setting.RepoRootPath, "user2", "repo1.git")
	index := filepath.Join(t.TempDir(), "index")
	run := func(stdin string, args ...string) string {
		c := exec.Command("git", args...)
		c.Dir = repoDir
		c.Stdin = strings.NewReader(stdin)
		c.Env = append(os.Environ(), "GIT_INDEX_FILE="+index, "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
		out, err := c.Output()
		require.NoError(t, err, "git %v", args)
		return strings.TrimSpace(string(out))
	}
	// commit writes the parent's tree with the files changed; no parent makes an orphan commit of the tree of from
	commit := func(parent, from string, files map[string]string) string {
		run("", "read-tree", from)
		for name, content := range files {
			run("", "update-index", "--add", "--cacheinfo", "100644,"+run(content, "hash-object", "-w", "--stdin")+","+name)
		}
		args := []string{"commit-tree", run("", "write-tree"), "-m", "x20c"}
		if parent != "" {
			args = append(args, "-p", parent)
		}
		return run("", args...)
	}
	base := run("", "rev-parse", "refs/heads/master")
	master := commit(base, base, map[string]string{"a.txt": "base"})
	run("", "update-ref", "refs/heads/master", master)
	approved := commit(master, master, map[string]string{"a.txt": "changed", "c.txt": "new"})

	doer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	reviewer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	issue := unittest.AssertExistsAndLoadBean(t, &issues_model.Issue{ID: 3})
	// approve resets branch2 and its approval, then pushes next
	approve := func(next string) *issues_model.Review {
		run("", "update-ref", "refs/heads/branch2", approved)
		run("", "update-ref", "refs/pull/3/head", approved)
		_, err := db.GetEngine(ctx).ID(2).Cols("merge_base").Update(&issues_model.PullRequest{MergeBase: master})
		require.NoError(t, err)
		review, err := issues_model.CreateReview(ctx, issues_model.CreateReviewOptions{Type: issues_model.ReviewTypeApprove, Issue: issue, Reviewer: reviewer, CommitID: approved, Official: true})
		require.NoError(t, err)
		run("", "update-ref", "refs/heads/branch2", next)
		AddTestPullRequestTask(TestPullRequestOptions{RepoID: 1, Doer: doer, Branch: "branch2", IsSync: true, IsForcePush: true, OldCommitID: approved, NewCommitID: next})
		return unittest.AssertExistsAndLoadBean(t, &issues_model.Review{ID: review.ID})
	}

	// a clean rebase onto an advanced base keeps the approval (no rule: kept approvals are only marked stale)
	advanced := commit(master, master, map[string]string{"other.txt": "x"})
	run("", "update-ref", "refs/heads/master", advanced)
	r := approve(commit(advanced, advanced, map[string]string{"a.txt": "changed", "c.txt": "new"}))
	assert.False(t, r.Stale, "clean rebase")
	run("", "update-ref", "refs/heads/master", master)

	// no merge base on a protected target, the project keeps approvals: kept and stale
	require.NoError(t, db.Insert(ctx, &git_model.ProtectedBranch{RepoID: 1, RuleName: "master"}))
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeRepo, ScopeID: 1, Key: registry.KeyApprovalsKeepOnPush, Value: true}})
	orphan := commit("", approved, nil)
	r = approve(orphan)
	assert.True(t, r.Stale, "orphan push")
	assert.False(t, r.Dismissed, "the project keeps approvals")
	registry.Replace(nil)

	// a rule lookup that fails dismisses
	lookup := test.MockVariableValue(&slithubProtectionRule, func(context.Context, int64, string) (*git_model.ProtectedBranch, error) {
		return nil, errors.New("db down")
	})
	r = approve(commit(approved, approved, map[string]string{"d.txt": "more"}))
	lookup()
	assert.True(t, r.Dismissed, "unreadable rule")

	// protected target: the orphan push and the revert of one approved file dismiss
	r = approve(orphan)
	assert.True(t, r.Dismissed, "orphan push")
	r = approve(commit(approved, approved, map[string]string{"a.txt": "base"}))
	assert.True(t, r.Stale, "revert")
	assert.True(t, r.Dismissed, "revert")

	// the base fixes line 1 of a file and the author merges it with "-s ours": same file lists, the fix is reverted
	master = commit(master, master, map[string]string{"f.txt": "bug\n2\n3\n4\n5\n6\n7\n8\nold\n"})
	run("", "update-ref", "refs/heads/master", master)
	approved = commit(master, master, map[string]string{"f.txt": "bug\n2\n3\n4\n5\n6\n7\n8\nnew\n"})
	fixed := commit(master, master, map[string]string{"f.txt": "fix\n2\n3\n4\n5\n6\n7\n8\nold\n"})
	run("", "update-ref", "refs/heads/master", fixed)
	r = approve(run("", "commit-tree", approved+"^{tree}", "-p", approved, "-p", fixed, "-m", "ours"))
	assert.True(t, r.Stale, "merge -s ours")
	assert.True(t, r.Dismissed, "merge -s ours")

	// .gitmodules hides a submodule from "git diff": a push that only moves its pointer still dismisses
	gitlink := func(parent, id string) string {
		run("", "read-tree", parent)
		run("", "update-index", "--add", "--cacheinfo", "160000,"+id+",s")
		return run("", "commit-tree", run("", "write-tree"), "-p", parent, "-m", "x20c")
	}
	master = gitlink(commit(fixed, fixed, map[string]string{".gitmodules": "[submodule \"s\"]\n\tpath = s\n\turl = ../s\n\tignore = all\n"}), base)
	run("", "update-ref", "refs/heads/master", master)
	approved = commit(master, master, map[string]string{"c.txt": "new"})
	r = approve(gitlink(approved, fixed))
	assert.True(t, r.Stale, "submodule pointer")
	assert.True(t, r.Dismissed, "submodule pointer")
}
