// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package secret

import (
	"testing"

	actions_model "gitea.dev/models/actions"
	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	environment_model "gitea.dev/models/slithub/environment"
	"gitea.dev/models/unittest"
	secret_module "gitea.dev/modules/secret"
	"gitea.dev/modules/setting"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGetSecretsOfTaskEnvironment(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	_, err := InsertEncryptedSecret(t.Context(), 0, 1, "SAME", "repo-value", "")
	require.NoError(t, err)
	env := &environment_model.Environment{RepoID: 1, Name: "production", LowerName: "production", RequireReviewers: false, BranchPolicy: environment_model.PolicyCustom}
	require.NoError(t, db.Insert(t.Context(), env))
	require.NoError(t, db.Insert(t.Context(), &environment_model.Branch{EnvironmentID: env.ID, Name: "env-*"}))
	data, err := secret_module.EncryptSecret(setting.SecretKey, "env-value")
	require.NoError(t, err)
	require.NoError(t, db.Insert(t.Context(), &environment_model.Secret{EnvironmentID: env.ID, Name: "SAME", Data: data}))
	for _, b := range []string{"env-open", "env-guarded"} {
		require.NoError(t, db.Insert(t.Context(), &git_model.Branch{RepoID: 1, Name: b, CommitID: "c2d72f548424103f01ee1dc02889c1e2bff816b0"}))
	}
	require.NoError(t, db.Insert(t.Context(), &git_model.ProtectedBranch{RepoID: 1, RuleName: "env-guarded"}))

	index := int64(9100)
	get := func(branch, key string) map[string]string {
		index++
		run := &actions_model.ActionRun{RepoID: 1, OwnerID: 2, TriggerUserID: 2, Index: index, Ref: "refs/heads/" + branch}
		require.NoError(t, db.Insert(t.Context(), run))
		job := &actions_model.ActionRunJob{RunID: run.ID, RepoID: 1, OwnerID: 2, JobID: "d", WorkflowPayload: []byte("on: push\njobs:\n  d:\n    runs-on: x\n" + key + "    steps:\n      - run: echo\n")}
		require.NoError(t, db.Insert(t.Context(), job))
		require.NoError(t, job.LoadAttributes(t.Context()))
		got, err := GetSecretsOfTask(t.Context(), &actions_model.ActionTask{Job: job, Token: "tok"})
		require.NoError(t, err)
		return got
	}
	const key = "    environment: production\n"
	assert.Equal(t, "env-value", get("env-guarded", key)["SAME"], "the environment secret wins")
	assert.Equal(t, "repo-value", get("env-guarded", "")["SAME"], "a job without the key")
	assert.Equal(t, map[string]string{"GITHUB_TOKEN": "tok", "GITEA_TOKEN": "tok", "SAME": "env-value"}, get("env-open", key), "withheld ref: tokens and environment secrets only")
}
