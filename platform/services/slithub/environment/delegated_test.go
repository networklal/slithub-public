// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package environment // slithub: BR-GOV-02-008

import (
	"context"
	"testing"

	actions_model "gitea.dev/models/actions"
	"gitea.dev/models/db"
	"gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/reqctx"
	"gitea.dev/modules/slithub/auditmeta"
	api "gitea.dev/modules/structs"
	"gitea.dev/modules/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// delegated is a request of member on whose behalf the service account sa acts.
func delegated(t *testing.T, member, sa int64) context.Context {
	ctx := reqctx.NewRequestContextForTest(t)
	auditmeta.SetDelegate(ctx, auditmeta.Delegate{ID: sa, MemberID: member})
	return ctx
}

// administer makes u an administrator collaborator; services/repository imports this package, so its helper cannot be used.
func administer(t *testing.T, repo *repo_model.Repository, u *user_model.User) {
	require.NoError(t, db.Insert(t.Context(), &repo_model.Collaboration{RepoID: repo.ID, UserID: u.ID, Mode: perm.AccessModeAdmin}))
	require.NoError(t, access_model.RecalculateUserAccess(t.Context(), repo, u.ID))
}

func TestAdminDelegated(t *testing.T) {
	repo, _, member := setup(t)
	ctx := t.Context()
	sa := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
	administer(t, repo, member)
	_, err := Put(ctx, member, repo, "prod", &api.SlithubEnvironmentOption{})
	require.NoError(t, err)
	custom := &api.SlithubEnvironmentOption{DeploymentBranchPolicy: &api.SlithubDeploymentBranchPolicy{CustomBranchPolicies: true}}
	_, err = Put(ctx, member, repo, "custom", custom)
	require.NoError(t, err)
	writes := func() map[string]error {
		d := delegated(t, member.ID, sa.ID)
		_, put := Put(d, member, repo, "prod", &api.SlithubEnvironmentOption{})
		_, branch := AddBranch(d, member, repo, "custom", "main", "branch")
		_, secret := SetSecret(d, member, repo, "prod", "TOKEN", "v")
		return map[string]error{"put": put, "branch": branch, "secret": secret}
	}
	for name, err := range writes() {
		assert.ErrorIs(t, err, util.ErrPermissionDenied, name)
		assert.ErrorContains(t, err, "only repository administrators can change environments", name)
	}
	administer(t, repo, sa)
	for name, err := range writes() {
		assert.NoError(t, err, name)
	}
}

func TestReviewDelegated(t *testing.T) {
	repo, owner, member := setup(t)
	ctx := t.Context()
	env, err := Put(ctx, owner, repo, "prod", &api.SlithubEnvironmentOption{Reviewers: []*api.SlithubEnvironmentReviewerOption{{Type: "User", ID: member.ID}}})
	require.NoError(t, err)
	run := newRun(t, 8801, actions_model.StatusBlocked, "prod")
	canApprove := func(ctx context.Context) bool {
		list, err := Pending(ctx, member, repo, run.ID)
		require.NoError(t, err)
		require.Len(t, list, 1)
		return list[0].CanApprove
	}
	d := delegated(t, member.ID, 5)
	assert.False(t, canApprove(d))
	_, err = Review(d, member, repo, run.ID, []int64{env.ID}, "approved", "")
	assert.ErrorContains(t, err, "you are not a required reviewer of environment prod")
	assert.True(t, canApprove(ctx))
}
