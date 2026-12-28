// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package runner

import (
	"testing"

	runnerv1 "gitea.dev/actionslib/runner/v1"
	actions_model "gitea.dev/models/actions"
	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	secret_model "gitea.dev/models/secret"
	environment_model "gitea.dev/models/slithub/environment"
	"gitea.dev/models/unittest"
	secret_module "gitea.dev/modules/secret"
	"gitea.dev/modules/setting"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestFilterLogRowsEnvironmentSecret(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	const value = "environment-mask-value"
	env := &environment_model.Environment{RepoID: 1, Name: "production", LowerName: "production"}
	require.NoError(t, db.Insert(t.Context(), env))
	data, err := secret_module.EncryptSecret(setting.SecretKey, value)
	require.NoError(t, err)
	require.NoError(t, db.Insert(t.Context(), &environment_model.Secret{EnvironmentID: env.ID, Name: "E", Data: data}))
	data, err = secret_module.EncryptSecret(setting.SecretKey, "first-line\nsecond-line\n")
	require.NoError(t, err)
	require.NoError(t, db.Insert(t.Context(), &environment_model.Secret{EnvironmentID: env.ID, Name: "LINES", Data: data}))
	require.NoError(t, db.Insert(t.Context(), &git_model.Branch{RepoID: 1, Name: "env-log", CommitID: "c2d72f548424103f01ee1dc02889c1e2bff816b0"}))
	require.NoError(t, db.Insert(t.Context(), &git_model.ProtectedBranch{RepoID: 1, RuleName: "env-log"}))
	run := &actions_model.ActionRun{RepoID: 1, OwnerID: 2, TriggerUserID: 2, Index: 9200, Ref: "refs/heads/env-log"}
	require.NoError(t, db.Insert(t.Context(), run))
	job := &actions_model.ActionRunJob{RunID: run.ID, RepoID: 1, OwnerID: 2, JobID: "d", WorkflowPayload: []byte("on: push\njobs:\n  d:\n    environment: production\n    runs-on: x\n    steps:\n      - run: echo\n")}
	require.NoError(t, db.Insert(t.Context(), job))

	check := func(state string) {
		task := &actions_model.ActionTask{JobID: job.ID, RepoID: 1, Token: "tok"}
		out, _, err := FilterLogRows(t.Context(), task, []*runnerv1.LogRow{{Time: timestamppb.Now(), Content: "x " + value + " y"}, {Time: timestamppb.Now(), Content: "plain"}, {Time: timestamppb.Now(), Content: "a first-line"}, {Time: timestamppb.Now(), Content: "b second-line"}})
		require.NoError(t, err)
		require.Len(t, out, 4, state)
		assert.Equal(t, "x *** y", out[0].Content, state)
		assert.Equal(t, "plain", out[1].Content, state)
		assert.Equal(t, "a ***", out[2].Content, state)
		assert.Equal(t, "b ***", out[3].Content, state)
	}
	released := func() bool {
		task := &actions_model.ActionTask{JobID: job.ID, RepoID: 1, Token: "tok"}
		require.NoError(t, task.LoadAttributes(t.Context()))
		got, err := secret_model.GetSecretsOfTask(t.Context(), task)
		require.NoError(t, err)
		return got["E"] == value
	}
	assert.True(t, released())
	check("start")

	env.RequireReviewers = true
	_, err = db.GetEngine(t.Context()).ID(env.ID).Cols("require_reviewers").Update(env)
	require.NoError(t, err)
	require.NoError(t, db.Insert(t.Context(), &environment_model.Reviewer{EnvironmentID: env.ID, UserID: 4}))
	assert.False(t, released(), "waiting: the release path alone would leak")
	check("wait")

	env.BranchPolicy = environment_model.PolicyCustom
	_, err = db.GetEngine(t.Context()).ID(env.ID).Cols("branch_policy").Update(env)
	require.NoError(t, err)
	check("refused")

	_, err = environment_model.DeleteUserRows(t.Context(), 4)
	require.NoError(t, err)
	check("reviewers erased")
}
