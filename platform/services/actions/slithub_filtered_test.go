// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package actions

import (
	"testing"

	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	repo_model "gitea.dev/models/repo"
	checksource_model "gitea.dev/models/slithub/checksource"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/commitstatus"
	"gitea.dev/modules/git"
	"gitea.dev/modules/glob"
	api "gitea.dev/modules/structs"
	webhook_module "gitea.dev/modules/webhook"
	pull_service "gitea.dev/services/pull"
	"gitea.dev/services/slithub/checksource"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// BR-REPO-05-007 Rule 2: the status of a filtered-out workflow never satisfies a required check.
func TestFilteredWorkflowStatusDoesNotSatisfyRequiredCheck(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 4})
	gitRepo, err := git.OpenRepository(t.Context(), repo)
	require.NoError(t, err)
	defer gitRepo.Close()
	commit, err := gitRepo.GetBranchCommit(t.Context(), repo.DefaultBranch)
	require.NoError(t, err)
	sha := commit.ID.String()

	content := []byte("name: p\non: push\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n")
	post := func() {
		require.NoError(t, CreateSkippedCommitStatusForFilteredWorkflow(t.Context(), repo, webhook_module.HookEventPush, "push", "p.yml", content,
			&api.PushPayload{HeadCommit: &api.PayloadCommit{ID: sha}}, "", []glob.Glob{glob.MustCompile("p / j (push)")}))
	}
	state := func() commitstatus.CommitStatusState {
		statuses, err := git_model.GetLatestCommitStatus(t.Context(), repo.ID, sha, db.ListOptionsAll)
		require.NoError(t, err)
		return pull_service.MergeRequiredContextsCommitStatus(statuses, []string{"p / j (push)"})
	}

	post()
	assert.False(t, state().IsSuccess())

	// a row as posted before the upgrade satisfies no required check either, with or without a pin
	statuses, err := git_model.GetLatestCommitStatus(t.Context(), repo.ID, sha, db.ListOptionsAll)
	require.NoError(t, err)
	require.NoError(t, createWorkflowCommitStatus(t.Context(), repo, sha, "old / j (push)", "old.yml", commitstatus.CommitStatusSkipped, "", "Skipped", false))
	statuses, err = git_model.GetLatestCommitStatus(t.Context(), repo.ID, sha, db.ListOptionsAll)
	require.NoError(t, err)
	required := []string{"old / j (push)"}
	assert.False(t, pull_service.MergeRequiredContextsCommitStatus(statuses, required).IsSuccess())
	pb := &git_model.ProtectedBranch{ID: 1001, RepoID: repo.ID, EnableStatusCheck: true, StatusCheckContexts: required}
	require.NoError(t, checksource_model.Replace(t.Context(), repo.ID, pb.ID, map[string]int64{required[0]: user_model.ActionsUserID}))
	pinned, err := checksource.Filter(t.Context(), repo.ID, sha, pb, statuses)
	require.NoError(t, err)
	assert.False(t, pull_service.MergeRequiredContextsCommitStatus(pinned, required).IsSuccess())

	// a real result of the same commit is kept
	require.NoError(t, createWorkflowCommitStatus(t.Context(), repo, sha, "p / j (push)", "p.yml", commitstatus.CommitStatusSuccess, "", "Successful in 1s", false))
	post()
	assert.True(t, state().IsSuccess())
}

// A filtered row blocks only when it is the only status of the required context.
func TestMergeRequiredContextsIgnoresFilteredRows(t *testing.T) {
	row := func(c string, state commitstatus.CommitStatusState, url, desc string) *git_model.CommitStatus {
		return &git_model.CommitStatus{Context: c, State: state, TargetURL: url, Description: desc, CreatorID: user_model.ActionsUserID}
	}
	filtered := func(c string) *git_model.CommitStatus {
		return row(c, commitstatus.CommitStatusSkipped, "", git_model.FilteredWorkflowDescription)
	}
	passed := func(c string) *git_model.CommitStatus {
		return row(c, commitstatus.CommitStatusSuccess, "/run/1", "Successful in 1s")
	}
	check := func(want commitstatus.CommitStatusState, required []string, statuses ...*git_model.CommitStatus) {
		t.Helper()
		assert.Equal(t, want, pull_service.MergeRequiredContextsCommitStatus(statuses, required))
	}
	success, pending := commitstatus.CommitStatusSuccess, commitstatus.CommitStatusPending

	check(pending, []string{"ci / *"}, filtered("ci / j (push)"))
	// the push of a topic branch is filtered, the pull_request run passed
	check(success, []string{"ci / *"}, filtered("ci / j (push)"), passed("ci / j (pull_request)"))
	// two workflow files with the same context, one left out
	check(success, []string{"ci / j (push)"}, filtered("ci / j (push)"), passed("ci / j (push)"))
	// no listed context: all rows count, as before
	check(success, nil, filtered("other / j (push)"), passed("ci / j (push)"))
	// a job skipped by its own condition has a run to link to and still passes
	check(success, []string{"ci / j (push)"}, row("ci / j (push)", commitstatus.CommitStatusSkipped, "/run/1", "Skipped"))
}
