// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package setting // slithub: BR-GOV-02-008

import (
	"context"
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/reqctx"
	"gitea.dev/modules/slithub/auditmeta"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// delegated is a request of member on whose behalf the service account sa acts.
func delegated(t *testing.T, member, sa int64) context.Context {
	ctx := reqctx.NewRequestContextForTest(t)
	auditmeta.SetDelegate(ctx, auditmeta.Delegate{ID: sa, MemberID: member})
	return ctx
}

// grant makes uid a collaborator of the repository with mode, as rows.
func grant(t *testing.T, repoID, uid int64, mode perm.AccessMode) {
	ctx := t.Context()
	_, err := db.GetEngine(ctx).Delete(&repo_model.Collaboration{RepoID: repoID, UserID: uid})
	require.NoError(t, err)
	_, err = db.GetEngine(ctx).Delete(&access_model.Access{RepoID: repoID, UserID: uid})
	require.NoError(t, err)
	require.NoError(t, db.Insert(ctx, &repo_model.Collaboration{RepoID: repoID, UserID: uid, Mode: mode}))
	require.NoError(t, db.Insert(ctx, &access_model.Access{RepoID: repoID, UserID: uid, Mode: mode}))
}

func TestRepoScopeWriteDelegated(t *testing.T) {
	prepare(t)
	ctx := t.Context()
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3}) // of org3, owned by user2
	grant(t, repo.ID, 5, perm.AccessModeRead)
	scope := repoScope(t, repo.ID)
	write := func(ctx context.Context) error {
		_, err := authorizeScope(ctx, user(t, 2), scope, opWrite)
		return err
	}
	assert.NoError(t, write(ctx))
	assert.Error(t, write(delegated(t, 2, 5)))
	require.NoError(t, db.Insert(ctx, &organization.TeamUser{OrgID: 3, TeamID: 1, UID: 5}))
	require.NoError(t, db.Insert(ctx, &organization.OrgUser{OrgID: 3, UID: 5}))
	assert.NoError(t, write(delegated(t, 2, 5)))
}
