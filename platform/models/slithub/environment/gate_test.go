// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package environment

import (
	"testing"

	actions_model "gitea.dev/models/actions"
	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	slithub_branchrule_model "gitea.dev/models/slithub/branchrule"
	"gitea.dev/models/unittest"
	secret_module "gitea.dev/modules/secret"
	"gitea.dev/modules/setting"
	webhook_module "gitea.dev/modules/webhook"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	unittest.MainTest(m)
}

var runIndex int64 = 9000

// newJob stores a run on ref of repository 1 with one waiting job whose workflow job has the given environment line.
func newJob(t *testing.T, ref, env string) *actions_model.ActionRunJob {
	t.Helper()
	runIndex++
	run := &actions_model.ActionRun{RepoID: 1, OwnerID: 2, TriggerUserID: 2, Index: runIndex, Ref: ref, Status: actions_model.StatusWaiting}
	require.NoError(t, db.Insert(t.Context(), run))
	payload := "on: push\njobs:\n  d:\n    runs-on: x\n" + env + "    steps:\n      - run: echo\n"
	job := &actions_model.ActionRunJob{RunID: run.ID, RepoID: 1, OwnerID: 2, JobID: "d", Name: "d", Status: actions_model.StatusWaiting, WorkflowPayload: []byte(payload)}
	require.NoError(t, db.Insert(t.Context(), job))
	return job
}

func newEnv(t *testing.T, name, policy string, reviewers ...int64) *Environment {
	t.Helper()
	env := &Environment{RepoID: 1, Name: name, LowerName: name, BranchPolicy: policy, RequireReviewers: len(reviewers) > 0}
	require.NoError(t, db.Insert(t.Context(), env))
	for _, id := range reviewers {
		require.NoError(t, db.Insert(t.Context(), &Reviewer{EnvironmentID: env.ID, UserID: id}))
	}
	return env
}

func newSecret(t *testing.T, env *Environment, name, value string) {
	t.Helper()
	data, err := secret_module.EncryptSecret(setting.SecretKey, value)
	require.NoError(t, err)
	require.NoError(t, db.Insert(t.Context(), &Secret{EnvironmentID: env.ID, Name: name, Data: data}))
}

func branches(t *testing.T, names ...string) {
	t.Helper()
	for _, n := range names {
		require.NoError(t, db.Insert(t.Context(), &git_model.Branch{RepoID: 1, Name: n, CommitID: "c2d72f548424103f01ee1dc02889c1e2bff816b0"}))
	}
}

func assertDecision(t *testing.T, job *actions_model.ActionRunJob, want Decision, msg string) {
	t.Helper()
	got, _, err := Decide(t.Context(), job)
	require.NoError(t, err)
	assert.Equal(t, want, got, msg)
}

const prod = "    environment: production\n"

func TestNameOfJob(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	for env, want := range map[string]struct {
		name string
		expr bool
	}{
		prod: {"production", false},
		"    environment: {name: production, url: \"${{ steps.d.outputs.url }}\"}\n": {"production", false},
		"    environment: ${{ inputs.env }}\n":                                       {"", true},
		"    environment: \"a\\0b\"\n":                                               {"", true},
		"    environment: {name: \"${{ x }}\"}\n":                                    {"", true},
		"    environment: [a]\n":                                                     {"", true},
		"    environment: {url: x}\n":                                                {"", true},
		"    environment: {name: [a]}\n":                                             {"", true},
		"    environment:\n":                                                         {"", false},
		"    environment: \"\"\n":                                                    {"", false},
		"":                                                                           {"", false},
	} {
		name, expr, _, err := NameOfJob(t.Context(), newJob(t, "refs/heads/main", env))
		require.NoError(t, err)
		assert.Equal(t, want.name, name, env)
		assert.Equal(t, want.expr, expr, env)
	}

	caller := newJob(t, "refs/heads/main", prod)
	child := newJob(t, "refs/heads/main", "")
	child.RunID, child.ParentJobID = caller.RunID, caller.ID
	name, _, own, err := NameOfJob(t.Context(), child)
	require.NoError(t, err)
	assert.Equal(t, "production", name)
	assert.False(t, own)
	child = newJob(t, "refs/heads/main", "    environment: test\n")
	child.RunID, child.ParentJobID = caller.RunID, caller.ID
	name, _, own, err = NameOfJob(t.Context(), child)
	require.NoError(t, err)
	assert.Equal(t, "test", name)
	assert.True(t, own)
}

func TestDecide(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	main := "refs/heads/env-main"
	queue := "refs/heads/slithub-queue/pr-1/env-main"
	branches(t, "env-main", "release/1", "release/a/b", "slithub-queue/pr-1/env-main")
	require.NoError(t, db.Insert(t.Context(), &git_model.Branch{RepoID: 1, Name: "release/gone", CommitID: "c2d72f548424103f01ee1dc02889c1e2bff816b0", IsDeleted: true}))

	assertDecision(t, newJob(t, main, ""), None, "no key")
	assertDecision(t, newJob(t, main, prod), None, "unknown name")
	assertDecision(t, newJob(t, main, "    environment: ${{ x }}\n"), None, "expression without environments")

	env := newEnv(t, "production", PolicyAll)
	assertDecision(t, newJob(t, main, "    environment: Production\n"), Start, "case")
	assertDecision(t, newJob(t, main, "    environment: ${{ x }}\n"), Refuse, "expression with environments")
	assertDecision(t, newJob(t, "refs/tags/v1", prod), Start, "tag under all")
	assertDecision(t, newJob(t, "refs/pull/1/head", prod), Start, "pull under all")

	setPolicy := func(policy string) {
		env.BranchPolicy = policy
		_, err := db.GetEngine(t.Context()).ID(env.ID).Cols("branch_policy").Update(env)
		require.NoError(t, err)
	}
	setPolicy(PolicyCustom)
	require.NoError(t, db.Insert(t.Context(), &Branch{EnvironmentID: env.ID, Name: "release/*"}))
	assertDecision(t, newJob(t, "refs/heads/release/1", prod), Start, "pattern")
	refused := []string{
		"refs/heads/release/a/b", main, "refs/tags/release/1", "refs/pull/1/head", "refs/heads/release/gone",
		"refs/heads/release/1~3", "refs/heads/release/1^2", "refs/heads/release/1-0-gc2d72f548424103f01ee1dc02889c1e2bff816b0",
	}
	for _, ref := range refused {
		assertDecision(t, newJob(t, ref, prod), Refuse, ref)
	}

	setPolicy(PolicyProtected)
	assertDecision(t, newJob(t, "refs/heads/release/1", prod), Refuse, "no rule")
	rule := &git_model.ProtectedBranch{RepoID: 1, RuleName: "**"}
	require.NoError(t, db.Insert(t.Context(), rule))
	require.NoError(t, slithub_branchrule_model.InsertDefault(t.Context(), 1, rule.ID))
	assertDecision(t, newJob(t, "refs/heads/release/1", prod), Refuse, "only the untouched default rule")
	require.NoError(t, slithub_branchrule_model.DeleteDefaultByRule(t.Context(), rule.ID))
	assertDecision(t, newJob(t, "refs/heads/release/1", prod), Start, "user rule")
	for _, ref := range append(refused[2:], queue) {
		assertDecision(t, newJob(t, ref, prod), Refuse, "protected "+ref)
	}

	setPolicy(PolicyAll)
	env.RequireReviewers = true
	_, err := db.GetEngine(t.Context()).ID(env.ID).Cols("require_reviewers").Update(env)
	require.NoError(t, err)
	job := newJob(t, main, prod)
	job.RunAttemptID = 7
	assertDecision(t, job, Wait, "every reviewer erased")
	require.NoError(t, db.Insert(t.Context(), &Reviewer{EnvironmentID: env.ID, UserID: 4}))
	assertDecision(t, job, Wait, "no review")
	review := &Review{RunID: job.RunID, RunAttemptID: 6, EnvironmentID: env.ID, UserID: 4, State: StateApproved}
	require.NoError(t, db.Insert(t.Context(), review))
	assertDecision(t, job, Wait, "approval of an older attempt")
	review = &Review{RunID: job.RunID, RunAttemptID: 7, EnvironmentID: env.ID, UserID: 4, State: StateApproved}
	require.NoError(t, db.Insert(t.Context(), review))
	assertDecision(t, job, Start, "approved")
	setPolicy(PolicyCustom)
	assertDecision(t, job, Refuse, "approved on a refused branch")
	setPolicy(PolicyAll)
	review.State = StateRejected
	_, err = db.GetEngine(t.Context()).ID(review.ID).Cols("state").Update(review)
	require.NoError(t, err)
	assertDecision(t, job, Refuse, "rejected")
}

func TestSecretsOfJob(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	main := "refs/heads/main"
	ruled := newEnv(t, "production", PolicyAll, 4)
	newSecret(t, ruled, "P", "prod-value")
	free := newEnv(t, "test", PolicyAll)
	newSecret(t, free, "T", "test-value")
	const testKey = "    environment: test\n"

	get := func(job *actions_model.ActionRunJob, repoAllowed bool) map[string]string {
		got, err := SecretsOfJob(t.Context(), job, repoAllowed)
		require.NoError(t, err)
		return got
	}
	waiting := newJob(t, main, prod)
	assert.Empty(t, get(waiting, true), "waiting")
	require.NoError(t, db.Insert(t.Context(), &Review{RunID: waiting.RunID, EnvironmentID: ruled.ID, UserID: 4, State: StateApproved}))
	assert.Equal(t, map[string]string{"P": "prod-value"}, get(waiting, false), "a rule releases where repository secrets are withheld")
	assert.Empty(t, get(newJob(t, main, testKey), false), "no rule, withheld ref")
	assert.Equal(t, map[string]string{"T": "test-value"}, get(newJob(t, main, testKey), true), "only its own environment")

	caller := newJob(t, main, testKey)
	child := newJob(t, main, "")
	child.RunID, child.ParentJobID = caller.RunID, caller.ID
	assert.Empty(t, get(child, true), "inherited environment")

	fork := newJob(t, main, testKey)
	_, err := db.GetEngine(t.Context()).Exec("UPDATE action_run SET is_fork_pull_request = ? WHERE id = ?", true, fork.RunID)
	require.NoError(t, err)
	assert.Empty(t, get(fork, true), "fork pull request")

	queued := newJob(t, "refs/heads/slithub-queue/pr-1/main", testKey)
	assert.Empty(t, get(queued, true), "started by hand on a merge queue branch")
	_, err = db.GetEngine(t.Context()).Exec("UPDATE action_run SET event = ? WHERE id = ?", webhook_module.HookEventMergeQueue, queued.RunID)
	require.NoError(t, err)
	queued.Run = nil
	assert.Equal(t, map[string]string{"T": "test-value"}, get(queued, true), "merge queue run")
}

func TestMaskValuesOfJob(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	main := "refs/heads/main"
	env := newEnv(t, "production", PolicyAll, 4)
	newSecret(t, env, "P", "prod-value")
	newEnv(t, "test", PolicyAll)
	get := func(job *actions_model.ActionRunJob) []string {
		got, err := MaskValuesOfJob(t.Context(), job)
		require.NoError(t, err)
		return got
	}
	job := newJob(t, main, prod)
	assert.Equal(t, []string{"prod-value"}, get(job), "waiting")
	env.BranchPolicy = PolicyCustom
	_, err := db.GetEngine(t.Context()).ID(env.ID).Cols("branch_policy").Update(env)
	require.NoError(t, err)
	assert.Equal(t, []string{"prod-value"}, get(job), "refused")
	_, err = DeleteUserRows(t.Context(), 4)
	require.NoError(t, err)
	assert.Equal(t, []string{"prod-value"}, get(job), "reviewers erased")
	assert.Empty(t, get(newJob(t, main, "    environment: test\n")))
	assert.Empty(t, get(newJob(t, main, "")))
	assert.Empty(t, get(newJob(t, main, "    environment: ${{ x }}\n")))
	child := newJob(t, main, "")
	child.RunID, child.ParentJobID = job.RunID, job.ID
	assert.Empty(t, get(child), "inherited")
	_, err = db.GetEngine(t.Context()).Exec("UPDATE action_run SET is_fork_pull_request = ? WHERE id = ?", true, job.RunID)
	require.NoError(t, err)
	job.Run = nil
	assert.Empty(t, get(job), "fork pull request")
}

func TestDeleteRepoRows(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	env := newEnv(t, "production", PolicyCustom, 4)
	newSecret(t, env, "P", "v")
	require.NoError(t, db.Insert(t.Context(), &Branch{EnvironmentID: env.ID, Name: "main"}))
	require.NoError(t, db.Insert(t.Context(), &Review{RunID: 1, EnvironmentID: env.ID, UserID: 4, State: StateApproved}))
	other := &Environment{RepoID: 2, Name: "production", LowerName: "production"}
	require.NoError(t, db.Insert(t.Context(), other))
	require.NoError(t, db.Insert(t.Context(), &Reviewer{EnvironmentID: other.ID, UserID: 4}))

	require.NoError(t, DeleteRepoRows(t.Context(), 1))
	for _, bean := range []any{&Reviewer{EnvironmentID: env.ID}, &Branch{EnvironmentID: env.ID}, &Secret{EnvironmentID: env.ID}, &Review{EnvironmentID: env.ID}, &Environment{ID: env.ID}} {
		unittest.AssertNotExistsBean(t, bean)
	}
	unittest.AssertExistsAndLoadBean(t, &Environment{ID: other.ID})
	unittest.AssertExistsAndLoadBean(t, &Reviewer{EnvironmentID: other.ID})
}

func TestDeleteUserRows(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	only := newEnv(t, "production", PolicyAll, 4)
	both := newEnv(t, "test", PolicyAll, 4, 5)
	n, err := DeleteUserRows(t.Context(), 4)
	require.NoError(t, err)
	assert.EqualValues(t, 2, n)
	ids, err := ReviewerIDs(t.Context(), both.ID)
	require.NoError(t, err)
	assert.Equal(t, []int64{5}, ids)
	assert.True(t, unittest.AssertExistsAndLoadBean(t, &Environment{ID: only.ID}).RequireReviewers)
}
