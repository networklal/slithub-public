// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package actions

import (
	"fmt"
	"strings"
	"testing"

	actions_model "gitea.dev/models/actions"
	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	repo_model "gitea.dev/models/repo"
	unit_model "gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/commitstatus"
	"gitea.dev/modules/git"
	"gitea.dev/modules/git/gitcmd"
	"gitea.dev/modules/glob"
	api "gitea.dev/modules/structs"
	webhook_module "gitea.dev/modules/webhook"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const mqWorkflow = "name: mq\non: merge_queue\njobs:\n  check:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo 1\n"

func TestMergeQueueRunStatusAndFork(t *testing.T) {
	event, sha, err := getCommitStatusEventNameAndCommitID(&actions_model.ActionRun{Event: webhook_module.HookEventMergeQueue, CommitSHA: "abc"})
	require.NoError(t, err)
	assert.Equal(t, "merge_queue", event)
	assert.Equal(t, "abc", sha)

	assert.True(t, isForkPullRequestInput(&notifyInput{SlithubForeign: true}))
	assert.False(t, isForkPullRequestInput(&notifyInput{}))
}

func TestMergeQueueSkippedStatus(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 4})
	branch := unittest.AssertExistsAndLoadBean(t, &git_model.Branch{RepoID: repo.ID, Name: repo.DefaultBranch})

	require.NoError(t, CreateSkippedCommitStatusForFilteredWorkflow(t.Context(), repo, webhook_module.HookEventMergeQueue, "merge_queue", "mq.yml",
		[]byte(mqWorkflow), &api.SlithubMergeQueuePayload{HeadSHA: branch.CommitID}, "", []glob.Glob{glob.MustCompile("mq / *")}))
	statuses := findCommitStatusesForContext(t, repo.ID, branch.CommitID, "mq / check (merge_queue)")
	require.Len(t, statuses, 1)
	assert.Equal(t, commitstatus.CommitStatusSkipped, statuses[0].State)
}

func TestGetMergeQueueRuns(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	const sha = "0123456789012345678901234567890123456789"
	insert := func(id int64, event string, status actions_model.Status, scoped, deferred bool) {
		run := &actions_model.ActionRun{
			ID: id, Index: id, RepoID: 4, OwnerID: 5, WorkflowID: "mq.yml", CommitSHA: sha, TriggerEvent: event,
			Status: status, IsScopedRun: scoped, WorkflowRepoID: 1,
		}
		require.NoError(t, db.Insert(t.Context(), run))
		require.NoError(t, db.Insert(t.Context(), &actions_model.ActionRunJob{
			ID: id, RunID: run.ID, RepoID: 4, Name: "check", Status: status, WorkflowPayload: []byte(mqWorkflow), IsMatrixDeferred: deferred,
		}))
	}
	insert(99601, "merge_queue", actions_model.StatusFailure, false, false)
	insert(99602, "push", actions_model.StatusRunning, false, false)

	runs, err := GetMergeQueueRuns(t.Context(), 4, sha)
	require.NoError(t, err)
	assert.False(t, runs.Unfinished)
	assert.False(t, runs.Open)
	assert.Equal(t, []string{"mq.yml"}, runs.NotPassed)
	assert.Equal(t, []string{"mq / check (merge_queue)"}, runs.Contexts)

	insert(99603, "merge_queue", actions_model.StatusBlocked, true, true)
	runs, err = GetMergeQueueRuns(t.Context(), 4, sha)
	require.NoError(t, err)
	assert.True(t, runs.Unfinished)
	assert.True(t, runs.Open)
	source := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	assert.Contains(t, runs.Contexts, source.FullName()+": mq / check (merge_queue)")
}

// Fork and AGit content in the queue commit must give a fork run: no secrets, a read-only job token.
func TestNotifyMergeQueueForeign(t *testing.T) {
	unittest.PrepareTestEnv(t)
	ctx := t.Context()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	user2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	_, err := db.GetEngine(ctx).Where("repo_id = ? AND type = ?", repo.ID, unit_model.TypeActions).Delete(new(repo_model.RepoUnit))
	require.NoError(t, err)
	require.NoError(t, db.Insert(ctx, &repo_model.RepoUnit{RepoID: repo.ID, Type: unit_model.TypeActions, Config: &repo_model.ActionsConfig{}}))

	gitRepo, err := git.OpenRepository(ctx, repo)
	require.NoError(t, err)
	defer gitRepo.Close()
	write := func(cmd *gitcmd.Command, stdin string) string {
		out, _, err := cmd.WithStdinBytes([]byte(stdin)).WithRepo(repo).RunStdString(ctx)
		require.NoError(t, err)
		return strings.TrimSpace(out)
	}
	id := write(gitcmd.NewCommand("hash-object", "-w", "--stdin"), mqWorkflow)
	id = write(gitcmd.NewCommand("mktree"), "100644 blob "+id+"\tmq.yml\n")
	id = write(gitcmd.NewCommand("mktree"), "040000 tree "+id+"\tworkflows\n")
	id = write(gitcmd.NewCommand("mktree"), "040000 tree "+id+"\t.gitea\n")
	tree, err := gitRepo.GetTree(ctx, id)
	require.NoError(t, err)
	sig := user2.NewGitSig()

	for i, foreign := range []bool{true, false} {
		sha, err := gitRepo.CommitTree(ctx, sig, sig, tree, git.CommitTreeOpts{Message: fmt.Sprintf("queue %d", i), NoGPGSign: true})
		require.NoError(t, err)
		branch := fmt.Sprintf("slithub-queue/pr-%d/master", i+1)
		require.NoError(t, git.UpdateRef(ctx, repo, git.BranchPrefix+branch, sha.String()))
		NotifyMergeQueue(ctx, repo, user2, branch, foreign, &api.SlithubMergeQueuePayload{HeadSHA: sha.String()})
		run := unittest.AssertExistsAndLoadBean(t, &actions_model.ActionRun{RepoID: repo.ID, CommitSHA: sha.String()})
		assert.Equal(t, foreign, run.IsForkPullRequest)
	}
}
