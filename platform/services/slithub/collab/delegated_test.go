// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package collab // slithub: BR-GOV-02-008

import (
	"context"
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/perm"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/reqctx"
	"gitea.dev/modules/slithub/auditmeta"
	"gitea.dev/modules/util"
	repo_service "gitea.dev/services/repository"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// delegated is a request of member on whose behalf the service account sa acts.
func delegated(t *testing.T, member, sa int64) context.Context {
	ctx := reqctx.NewRequestContextForTest(t)
	auditmeta.SetDelegate(ctx, auditmeta.Delegate{ID: sa, MemberID: member})
	return ctx
}

func TestAccessListDelegated(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	member := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	sa := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 5})
	require.NoError(t, repo_service.AddOrUpdateCollaborator(ctx, repo, member, perm.AccessModeAdmin))
	list := func(ctx context.Context) error {
		_, _, err := AccessList(ctx, member, repo, db.ListOptions{Page: 1, PageSize: 10})
		return err
	}
	assert.NoError(t, list(ctx))
	assert.ErrorIs(t, list(delegated(t, member.ID, sa.ID)), util.ErrPermissionDenied)
	require.NoError(t, repo_service.AddOrUpdateCollaborator(ctx, repo, sa, perm.AccessModeAdmin))
	assert.NoError(t, list(delegated(t, member.ID, sa.ID)))
}
