// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package actions // slithub: BR-ADMIN-03-024

import (
	"testing"

	actions_model "gitea.dev/models/actions"
	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unit"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/slithub/registry"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestReusableWorkflowTokenPolicy (X4-06): with actions.enforce_token_policy at the owner, a repository override of
// the job token policy is ignored by the reusable-workflow expansion; the child job gets the owner default.
// Package actions because insertCallerChildren is unexported (A-47).
func TestReusableWorkflowTokenPolicy(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	ctx := t.Context()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 4})
	require.NoError(t, actions_model.SetOwnerActionsConfig(ctx, repo.OwnerID, actions_model.OwnerActionsConfig{TokenPermissionMode: repo_model.ActionsTokenPermissionModeRestricted}))
	ru := unittest.AssertExistsAndLoadBean(t, &repo_model.RepoUnit{RepoID: repo.ID, Type: unit.TypeActions})
	ru.Config = &repo_model.ActionsConfig{OverrideOwnerConfig: true, TokenPermissionMode: repo_model.ActionsTokenPermissionModePermissive}
	require.NoError(t, repo_model.UpdateRepoUnitConfig(ctx, ru))
	ownerDefault := repo_model.MakeRestrictedPermissions()
	repoDefault := (&repo_model.ActionsConfig{TokenPermissionMode: repo_model.ActionsTokenPermissionModePermissive}).GetDefaultTokenPermissions()
	require.NotEqual(t, ownerDefault, repoDefault)

	called := []byte("on: workflow_call\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n")
	childPerms := func(index int64) *repo_model.ActionsTokenPermissions {
		run := &actions_model.ActionRun{RepoID: repo.ID, OwnerID: repo.OwnerID, Index: index, TriggerUserID: 1, TriggerEvent: "push", EventPayload: "{}"}
		require.NoError(t, db.Insert(ctx, run))
		require.NoError(t, run.LoadAttributes(ctx))
		attempt := &actions_model.ActionRunAttempt{RepoID: run.RepoID, RunID: run.ID, Attempt: 1}
		require.NoError(t, db.Insert(ctx, attempt))
		caller := &actions_model.ActionRunJob{RunID: run.ID, RunAttemptID: attempt.ID, RepoID: run.RepoID, OwnerID: run.OwnerID, JobID: "caller", AttemptJobID: 1, IsReusableCaller: true}
		require.NoError(t, db.Insert(ctx, caller))
		require.NoError(t, insertCallerChildren(ctx, run, attempt, caller, called, run.RepoID, run.CommitSHA, nil, nil))
		for _, job := range runJobs(t, run.ID, attempt.ID) {
			if job.ParentJobID == caller.ID {
				return job.TokenPermissions
			}
		}
		t.Fatal("no child job")
		return nil
	}

	registry.Replace(nil)
	p := childPerms(9801)
	require.NotNil(t, p)
	assert.Equal(t, repoDefault, *p, "without enforcement the repository override applies")

	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyActionsEnforceTokenPolicy, Value: true}})
	p = childPerms(9802)
	require.NotNil(t, p)
	assert.Equal(t, ownerDefault, *p, "with enforcement the owner default applies")
}
