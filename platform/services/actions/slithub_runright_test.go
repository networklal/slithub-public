// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package actions

import (
	"testing"

	"gitea.dev/actionslib/pkg/model"
	actions_model "gitea.dev/models/actions"
	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/git"
	"gitea.dev/modules/reqctx"
	"gitea.dev/modules/util"
	slithub_actionvar "gitea.dev/services/slithub/actionvar"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// repository 1 belongs to user2; user4 holds no permission on it. The rule lets only user2 push or merge.
func protectMaster(t *testing.T) (*repo_model.Repository, *user_model.User, *user_model.User) {
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	user2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	user4 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	_, err := db.GetEngine(t.Context()).Where("repo_id = ?", 1).Delete(new(git_model.ProtectedBranch))
	require.NoError(t, err)
	require.NoError(t, db.Insert(t.Context(), &git_model.ProtectedBranch{RepoID: 1, RuleName: "master", CanPush: true, EnableWhitelist: true, WhitelistUserIDs: []int64{user2.ID}, EnableMergeWhitelist: true}))
	return repo, user2, user4
}

func TestDispatchRefusedOnProtectedBranch(t *testing.T) {
	unittest.PrepareTestEnv(t)
	repo, user2, user4 := protectMaster(t)
	gitRepo, closer, err := git.RepositoryFromContextOrOpen(t.Context(), repo)
	require.NoError(t, err)
	defer closer.Close()
	before, err := db.GetEngine(t.Context()).Count(new(actions_model.ActionRun))
	require.NoError(t, err)
	noInputs := func(*model.WorkflowDispatch, map[string]any) error { return nil }

	for _, ref := range []string{"master", "refs/heads/master"} {
		_, err = DispatchActionWorkflow(reqctx.NewRequestContextForTest(t), user4, repo, gitRepo, "x.yml", ref, 0, noInputs)
		require.ErrorIs(t, err, util.ErrPermissionDenied, ref)
		assert.Contains(t, err.Error(), "protected_ref_run")
	}
	after, err := db.GetEngine(t.Context()).Count(new(actions_model.ActionRun))
	require.NoError(t, err)
	assert.Equal(t, before, after, "no run is created")

	// control: the user on the lists passes the gate (the workflow file does not exist, so the call stops later)
	_, err = DispatchActionWorkflow(reqctx.NewRequestContextForTest(t), user2, repo, gitRepo, "x.yml", "master", 0, noInputs)
	require.Error(t, err)
	assert.NotErrorIs(t, err, util.ErrPermissionDenied)
}

func TestRerunRefusedOnProtectedBranch(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	repo, user2, user4 := protectMaster(t)
	run := &actions_model.ActionRun{ID: 1, RepoID: 1, Ref: "refs/heads/master", Status: actions_model.StatusSuccess}
	attempts, err := db.GetEngine(t.Context()).Count(new(actions_model.ActionRunAttempt))
	require.NoError(t, err)

	_, err = RerunWorkflowRunJobs(t.Context(), repo, run, user4, nil)
	require.ErrorIs(t, err, util.ErrPermissionDenied)
	assert.Contains(t, err.Error(), "protected_ref_run")
	require.ErrorIs(t, validateRerun(t.Context(), run, repo, user4, nil), util.ErrPermissionDenied)
	after, err := db.GetEngine(t.Context()).Count(new(actions_model.ActionRunAttempt))
	require.NoError(t, err)
	assert.Equal(t, attempts, after, "no attempt is written")

	// control: a user on the lists is not refused by the gate (a later check may still stop the call)
	err = validateRerun(t.Context(), run, repo, user2, nil)
	assert.NotErrorIs(t, err, util.ErrPermissionDenied)
}

// A name such as "master-0-g<commit>" resolves to that commit without being a branch or tag (BR-REPO-05-018).
func TestDispatchNeedsExistingRef(t *testing.T) {
	unittest.PrepareTestEnv(t)
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	user2 := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	gitRepo, closer, err := git.RepositoryFromContextOrOpen(t.Context(), repo)
	require.NoError(t, err)
	defer closer.Close()
	head, err := gitRepo.GetBranchCommit(t.Context(), "master")
	require.NoError(t, err)
	before, err := db.GetEngine(t.Context()).Count(new(actions_model.ActionRun))
	require.NoError(t, err)
	noInputs := func(*model.WorkflowDispatch, map[string]any) error { return nil }
	name := "master-0-g" + head.ID.String()
	_, err = gitRepo.GetBranchCommit(t.Context(), name)
	t.Logf("git resolves the crafted name: %v", err == nil)

	for _, ref := range []string{name, "refs/heads/" + name, "refs/tags/" + name, head.ID.String()} {
		_, err = DispatchActionWorkflow(reqctx.NewRequestContextForTest(t), user2, repo, gitRepo, "x.yml", ref, 0, noInputs)
		require.ErrorIs(t, err, util.ErrNotExist, ref)
		assert.Contains(t, err.Error(), "doesn't exist", ref)

		run := &actions_model.ActionRun{ID: 1, RepoID: 1, Ref: ref, TriggerEvent: "workflow_dispatch", Status: actions_model.StatusSuccess}
		require.ErrorIs(t, validateRerun(t.Context(), run, repo, user2, nil), util.ErrInvalidArgument, ref)
	}
	after, err := db.GetEngine(t.Context()).Count(new(actions_model.ActionRun))
	require.NoError(t, err)
	assert.Equal(t, before, after, "no run is created")
	for _, ref := range []string{"master", "refs/heads/master"} {
		assert.True(t, slithub_actionvar.RefExists(t.Context(), repo, git.RefNameFromBranch(git.RefName(ref).ShortName())), ref)
	}
}
