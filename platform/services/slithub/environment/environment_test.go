// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package environment

import (
	"strconv"
	"strings"
	"sync"
	"testing"

	actions_model "gitea.dev/models/actions"
	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	model "gitea.dev/models/slithub/environment"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/util"

	_ "gitea.dev/models"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	unittest.MainTest(m)
}

// repository 1 is owned by user 2; user 4 is a write collaborator of it
func setup(t *testing.T) (*repo_model.Repository, *user_model.User, *user_model.User) {
	t.Helper()
	require.NoError(t, unittest.PrepareTestDatabase())
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	if has, err := db.GetEngine(t.Context()).Get(&repo_model.RepoUnit{RepoID: 1, Type: unit.TypeActions}); err == nil && !has {
		require.NoError(t, db.Insert(t.Context(), &repo_model.RepoUnit{RepoID: 1, Type: unit.TypeActions}))
	}
	owner := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	writer := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	return repo, owner, writer
}

func reviewers(ids ...int64) *api.SlithubEnvironmentOption {
	opt := &api.SlithubEnvironmentOption{}
	for _, id := range ids {
		opt.Reviewers = append(opt.Reviewers, &api.SlithubEnvironmentReviewerOption{Type: "User", ID: id})
	}
	return opt
}

var (
	custom    = &api.SlithubDeploymentBranchPolicy{CustomBranchPolicies: true}
	protected = &api.SlithubDeploymentBranchPolicy{ProtectedBranches: true}
)

func refused(t *testing.T, err, kind error, text string) {
	t.Helper()
	require.ErrorIs(t, err, kind, text)
	msg, _ := util.ErrorUnwrapForUser(err)
	assert.Contains(t, msg, text)
}

func TestPut(t *testing.T) {
	repo, owner, writer := setup(t)
	ctx := t.Context()

	_, err := Put(ctx, writer, repo, "production", reviewers())
	refused(t, err, util.ErrPermissionDenied, "only repository administrators can change environments")
	_, err = Put(ctx, nil, repo, "production", reviewers())
	require.ErrorIs(t, err, util.ErrPermissionDenied)

	bad := func(name string, opt *api.SlithubEnvironmentOption, text string) {
		_, err := Put(ctx, owner, repo, name, opt)
		refused(t, err, util.ErrUnprocessableContent, text)
	}
	bad("bad*name", reviewers(), "environment name: use 1 to 255")
	bad("p", &api.SlithubEnvironmentOption{WaitTimer: 1}, "wait_timer: not supported")
	bad("p", &api.SlithubEnvironmentOption{PreventSelfReview: true}, "prevent_self_review: not supported")
	bad("p", &api.SlithubEnvironmentOption{CanAdminsBypass: true}, "can_admins_bypass: not supported")
	bad("p", &api.SlithubEnvironmentOption{Reviewers: []*api.SlithubEnvironmentReviewerOption{{Type: "Team", ID: 1}}}, "reviewers: only type User is supported")
	bad("p", &api.SlithubEnvironmentOption{DeploymentBranchPolicy: &api.SlithubDeploymentBranchPolicy{}}, "set exactly one of")
	bad("p", &api.SlithubEnvironmentOption{DeploymentBranchPolicy: &api.SlithubDeploymentBranchPolicy{ProtectedBranches: true, CustomBranchPolicies: true}}, "set exactly one of")
	many := make([]int64, maxPerRequest+1)
	for i := range many {
		many[i] = int64(i + 1000)
	}
	bad("p", reviewers(many...), "reviewers: at most 100")
	for _, id := range []int64{3, 9, 99999} { // an organisation, an inactive user, nobody
		bad("p", reviewers(id), "reviewers: user "+strconv.FormatInt(id, 10)+" cannot read this repository")
	}
	_, err = db.GetEngine(ctx).Exec("UPDATE `user` SET visibility = 2 WHERE id = 10")
	require.NoError(t, err)
	bad("p", reviewers(10), "reviewers: user 10 cannot read this repository")
	require.NoError(t, db.Insert(ctx, &repo_model.Collaboration{RepoID: 1, UserID: 10, Mode: 2}))
	_, err = Put(ctx, owner, repo, "hidden", reviewers(10))
	require.NoError(t, err)

	opt := reviewers(4, 4)
	opt.DeploymentBranchPolicy = custom
	env, err := Put(ctx, owner, repo, "Production", opt)
	require.NoError(t, err)
	ids, err := model.ReviewerIDs(ctx, env.ID)
	require.NoError(t, err)
	assert.Equal(t, []int64{4}, ids)
	_, err = AddBranch(ctx, owner, repo, "production", "main", "")
	require.NoError(t, err)

	again, err := Put(ctx, owner, repo, "PRODUCTION", &api.SlithubEnvironmentOption{DeploymentBranchPolicy: protected})
	require.NoError(t, err)
	assert.Equal(t, env.ID, again.ID)
	assert.False(t, again.RequireReviewers)
	unittest.AssertNotExistsBean(t, &model.Branch{EnvironmentID: env.ID})
	unittest.AssertNotExistsBean(t, &model.Reviewer{EnvironmentID: env.ID})

	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := range errs {
		wg.Go(func() { _, errs[i] = Put(ctx, owner, repo, "twice", reviewers()) })
	}
	wg.Wait()
	require.NoError(t, errs[0])
	require.NoError(t, errs[1])
	unittest.AssertCount(t, &model.Environment{RepoID: 1, LowerName: "twice"}, 1)

	// R8, RE-16: lifting the protection of an environment whose reviewers were all erased shows in the event
	_, err = Put(ctx, owner, repo, "erased", reviewers(4))
	require.NoError(t, err)
	_, err = model.DeleteUserRows(ctx, 4)
	require.NoError(t, err)
	_, err = Put(ctx, owner, repo, "erased", reviewers())
	require.NoError(t, err)
	var change struct {
		Before struct {
			Required bool `json:"require_reviewers"`
		} `json:"before"`
		After struct {
			Required bool `json:"require_reviewers"`
		} `json:"after"`
	}
	require.NoError(t, json.Unmarshal([]byte(events(t, ActionUpdate)[0].Metadata), &change))
	assert.True(t, change.Before.Required)
	assert.False(t, change.After.Required)
}

// events returns the recorded events of an action, newest first.
func events(t *testing.T, action audit_model.Action) (list []*audit_model.Event) {
	t.Helper()
	require.NoError(t, db.GetEngine(t.Context()).Where("action = ?", string(action)).Desc("id").Find(&list))
	return list
}

func TestSetSecret(t *testing.T) {
	repo, owner, writer := setup(t)
	ctx := t.Context()
	env, err := Put(ctx, owner, repo, "production", reviewers())
	require.NoError(t, err)

	_, err = SetSecret(ctx, writer, repo, "production", "S", "v")
	require.ErrorIs(t, err, util.ErrPermissionDenied)
	_, err = SetSecret(ctx, owner, repo, "none", "S", "v")
	refused(t, err, util.ErrNotExist, "environment not found")
	for name, value := range map[string]string{"GITHUB_X": "v", strings.Repeat("a", 256): "v", "EMPTY": "", "BIG": strings.Repeat("a", maxValue+1)} {
		_, err = SetSecret(ctx, owner, repo, "production", name, value)
		require.ErrorIs(t, err, util.ErrUnprocessableContent, name)
	}

	created, err := SetSecret(ctx, owner, repo, "production", "same", "one")
	require.NoError(t, err)
	assert.True(t, created)
	created, err = SetSecret(ctx, owner, repo, "production", "Same", "two")
	require.NoError(t, err)
	assert.False(t, created)
	list, err := ListSecrets(ctx, owner, repo, "production")
	require.NoError(t, err)
	require.Len(t, list, 1)
	assert.Equal(t, "SAME", list[0].Name)
	assert.NotContains(t, list[0].Data, "two")
	_, err = ListSecrets(ctx, writer, repo, "production")
	require.ErrorIs(t, err, util.ErrPermissionDenied)
	require.NoError(t, DeleteSecret(ctx, owner, repo, "production", "same"))
	refused(t, DeleteSecret(ctx, owner, repo, "production", "same"), util.ErrNotExist, "secret not found")
	unittest.AssertNotExistsBean(t, &model.Secret{EnvironmentID: env.ID})
}

func TestBranchPolicy(t *testing.T) {
	repo, owner, writer := setup(t)
	ctx := t.Context()
	env, err := Put(ctx, owner, repo, "production", reviewers())
	require.NoError(t, err)
	_, err = AddBranch(ctx, owner, repo, "production", "main", "")
	refused(t, err, util.ErrUnprocessableContent, "does not use custom branch policies")
	_, err = Put(ctx, owner, repo, "production", &api.SlithubEnvironmentOption{DeploymentBranchPolicy: custom})
	require.NoError(t, err)
	for _, c := range []struct{ name, typ, text string }{
		{"rel/*", "tag", "type: only branch is supported"},
		{"", "", "name: use 1 to 255 characters"},
		{strings.Repeat("a", 256), "branch", "name: use 1 to 255 characters"},
		{"a\x00b", "", "name: invalid pattern"},
		{"[", "", "name: invalid pattern"},
	} {
		_, err = AddBranch(ctx, owner, repo, "production", c.name, c.typ)
		refused(t, err, util.ErrUnprocessableContent, c.text)
	}
	branch, err := AddBranch(ctx, owner, repo, "production", "main", "")
	require.NoError(t, err)
	_, err = AddBranch(ctx, owner, repo, "production", "main", "branch")
	refused(t, err, util.ErrAlreadyExist, "branch policy main already exists")
	require.ErrorIs(t, DeleteBranch(ctx, writer, repo, "production", branch.ID), util.ErrPermissionDenied)
	require.NoError(t, DeleteBranch(ctx, owner, repo, "production", branch.ID))
	refused(t, DeleteBranch(ctx, owner, repo, "production", branch.ID), util.ErrNotExist, "branch policy not found")
	for i := range maxPerRequest {
		require.NoError(t, db.Insert(ctx, &model.Branch{EnvironmentID: env.ID, Name: "b" + strconv.Itoa(i)}))
	}
	_, err = AddBranch(ctx, owner, repo, "production", "one-more", "")
	refused(t, err, util.ErrUnprocessableContent, "deployment branch policies: at most 100")
	_, err = AddBranch(ctx, owner, repo, "production", "b0", "")
	refused(t, err, util.ErrAlreadyExist, "already exists")

	require.NoError(t, Delete(ctx, owner, repo, "production"))
	refused(t, Delete(ctx, owner, repo, "production"), util.ErrNotExist, "environment not found")
}

func newRun(t *testing.T, index int64, status actions_model.Status, envs ...string) *actions_model.ActionRun {
	t.Helper()
	run := &actions_model.ActionRun{RepoID: 1, OwnerID: 2, TriggerUserID: 4, Index: index, Ref: "refs/heads/master", Status: status}
	require.NoError(t, db.Insert(t.Context(), run))
	for i, env := range envs {
		require.NoError(t, db.Insert(t.Context(), &actions_model.ActionRunJob{
			RunID: run.ID, RepoID: 1, OwnerID: 2, JobID: "j" + strconv.Itoa(i), Status: status,
			WorkflowPayload: []byte("on: push\njobs:\n  d:\n    environment: " + env + "\n    runs-on: x\n    steps:\n      - run: echo\n"),
		}))
	}
	return run
}

func TestReviewAndPending(t *testing.T) {
	repo, owner, writer := setup(t)
	ctx := t.Context()
	test, err := Put(ctx, owner, repo, "test", reviewers(writer.ID))
	require.NoError(t, err)
	production, err := Put(ctx, owner, repo, "production", reviewers(owner.ID))
	require.NoError(t, err)
	open, err := Put(ctx, owner, repo, "open", reviewers())
	require.NoError(t, err)
	_, err = Put(ctx, owner, repo, "branches", &api.SlithubEnvironmentOption{DeploymentBranchPolicy: custom})
	require.NoError(t, err)
	refusedBranch := reviewers(owner.ID)
	refusedBranch.DeploymentBranchPolicy = custom
	_, err = Put(ctx, owner, repo, "nobranch", refusedBranch)
	require.NoError(t, err)

	run := newRun(t, 9400, actions_model.StatusBlocked, "test", "production", "open", "branches", "nobranch")
	for doer, can := range map[*user_model.User][]bool{writer: {false, true}, owner: {true, false}, nil: {false, false}} {
		list, err := Pending(ctx, doer, repo, run.ID)
		require.NoError(t, err)
		require.Len(t, list, 2)
		assert.Equal(t, "production", list[0].Environment.Name)
		assert.Equal(t, can, []bool{list[0].CanApprove, list[1].CanApprove})
	}
	_, err = Pending(ctx, owner, repo, 999999)
	refused(t, err, util.ErrNotExist, "run not found")

	review := func(doer *user_model.User, state, comment string, ids ...int64) error {
		_, err := Review(ctx, doer, repo, run.ID, ids, state, comment)
		return err
	}
	refused(t, review(owner, "maybe", "", production.ID), util.ErrUnprocessableContent, "state: use approved or rejected")
	refused(t, review(owner, "approved", ""), util.ErrUnprocessableContent, "environment_ids: required")
	refused(t, review(owner, "approved", strings.Repeat("a", maxComment+1), production.ID), util.ErrUnprocessableContent, "comment: at most 65535 bytes")
	refused(t, review(owner, "approved", "a\x00", production.ID), util.ErrUnprocessableContent, "comment: invalid character")
	many := make([]int64, maxPerRequest+1)
	for i := range many {
		many[i] = int64(i + 1)
	}
	refused(t, review(owner, "approved", "", many...), util.ErrUnprocessableContent, "environment_ids: at most 100")
	refused(t, review(owner, "approved", "", 999999), util.ErrNotExist, "environment not found")
	refused(t, review(writer, "approved", "", test.ID, production.ID), util.ErrPermissionDenied, "you are not a required reviewer of environment production")
	refused(t, review(writer, "approved", "", production.ID), util.ErrPermissionDenied, "not a required reviewer") // the owner-only environment
	refused(t, review(owner, "approved", "", open.ID), util.ErrPermissionDenied, "not a required reviewer")
	unittest.AssertCount(t, &model.Review{RunID: run.ID}, 0)
	old := newRun(t, 9401, actions_model.StatusSuccess, "production")
	_, err = Review(ctx, owner, repo, old.ID, []int64{production.ID}, "approved", "")
	refused(t, err, util.ErrUnprocessableContent, "environment production has no pending deployment in this run")

	version := func(ownerID, repoID int64) int64 {
		v, err := actions_model.GetTasksVersionByScope(ctx, ownerID, repoID)
		require.NoError(t, err)
		return v
	}
	before := []int64{version(0, 0), version(repo.OwnerID, 0), version(0, repo.ID)}
	require.NoError(t, review(writer, "approved", "ok", test.ID)) // the user who triggered the run
	for i, v := range []int64{version(0, 0), version(repo.OwnerID, 0), version(0, repo.ID)} {
		assert.Greater(t, v, before[i])
	}
	refused(t, review(writer, "rejected", "", test.ID), util.ErrUnprocessableContent, "no pending deployment")
	list, err := Pending(ctx, owner, repo, run.ID)
	require.NoError(t, err)
	require.Len(t, list, 1)

	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := range errs {
		wg.Go(func() { errs[i] = review(owner, "approved", "", production.ID) })
	}
	wg.Wait()
	if errs[0] != nil {
		errs[0], errs[1] = errs[1], errs[0]
	}
	require.NoError(t, errs[0])
	refused(t, errs[1], util.ErrUnprocessableContent, "no pending deployment")
	unittest.AssertCount(t, &model.Review{RunID: run.ID}, 2)

	sql := func(query string, args ...any) {
		_, err := db.GetEngine(ctx).Exec(append([]any{query}, args...)...)
		require.NoError(t, err)
	}
	listed := func(r *actions_model.ActionRun) int {
		list, err := Pending(ctx, owner, repo, r.ID)
		require.NoError(t, err)
		return len(list)
	}
	// a waiting job of an older attempt is not pending
	retried := newRun(t, 9402, actions_model.StatusWaiting, "production", "production")
	sql("UPDATE action_run_job SET run_attempt_id = 901 WHERE run_id = ? AND job_id = 'j0'", retried.ID)
	sql("UPDATE action_run_job SET run_attempt_id = 902, status = ? WHERE run_id = ? AND job_id = 'j1'", actions_model.StatusSuccess, retried.ID)
	sql("UPDATE action_run SET latest_attempt_id = 901 WHERE id = ?", retried.ID)
	assert.Equal(t, 1, listed(retried))
	sql("UPDATE action_run SET latest_attempt_id = 902 WHERE id = ?", retried.ID)
	assert.Zero(t, listed(retried))

	// a job that calls a reusable workflow is not pending itself
	calling := newRun(t, 9403, actions_model.StatusWaiting, "production")
	assert.Equal(t, 1, listed(calling))
	sql("UPDATE action_run_job SET is_reusable_caller = ? WHERE run_id = ?", true, calling.ID)
	assert.Zero(t, listed(calling))

	// one deployment_review event per environment
	second, err := Put(ctx, owner, repo, "second", reviewers(owner.ID))
	require.NoError(t, err)
	both := newRun(t, 9404, actions_model.StatusBlocked, "production", "second")
	recorded := len(events(t, ActionReview))
	_, err = Review(ctx, owner, repo, both.ID, []int64{production.ID, second.ID}, "rejected", "")
	require.NoError(t, err)
	after := events(t, ActionReview)
	require.Len(t, after, recorded+2)
	assert.Contains(t, after[0].Metadata+after[1].Metadata, `"second"`)
	assert.Contains(t, after[0].Metadata+after[1].Metadata, `"production"`)
}
