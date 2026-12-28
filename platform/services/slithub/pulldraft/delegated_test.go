// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package pulldraft_test // slithub: BR-GOV-02-008

import (
	"context"
	"testing"

	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/perm"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/reqctx"
	"gitea.dev/modules/slithub/auditmeta"
	"gitea.dev/modules/util"
	repo_service "gitea.dev/services/repository"
	"gitea.dev/services/slithub/pulldraft"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// delegated is a request of member on whose behalf the service account sa acts.
func delegated(t *testing.T, member, sa int64) context.Context {
	ctx := reqctx.NewRequestContextForTest(t)
	auditmeta.SetDelegate(ctx, auditmeta.Delegate{ID: sa, MemberID: member})
	return ctx
}

func TestCheckConvertDelegated(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	member := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	sa := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
	require.NoError(t, repo_service.AddOrUpdateCollaborator(ctx, repo, member, perm.AccessModeAdmin))
	pull := &issues_model.Issue{RepoID: repo.ID, Repo: repo, IsPull: true, PosterID: 2}
	convert := func(ctx context.Context) error { return pulldraft.CheckConvert(ctx, member, pull, "x", "WIP: x") }
	assert.NoError(t, convert(ctx))
	assert.ErrorIs(t, convert(delegated(t, member.ID, sa.ID)), util.ErrPermissionDenied)
	require.NoError(t, repo_service.AddOrUpdateCollaborator(ctx, repo, sa, perm.AccessModeAdmin))
	assert.NoError(t, convert(delegated(t, member.ID, sa.ID)))
}
