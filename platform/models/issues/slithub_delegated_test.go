// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package issues_test // slithub: BR-GOV-02-008

import (
	"context"
	"testing"

	"gitea.dev/models/db"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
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

func TestMaintainerWriteDelegated(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	pr := unittest.AssertExistsAndLoadBean(t, &issues_model.PullRequest{ID: 2}) // open, repo 1, head branch2
	_, err := db.GetEngine(ctx).Exec("UPDATE pull_request SET allow_maintainer_edit = ? WHERE id = ?", true, pr.ID)
	require.NoError(t, err)
	_, err = db.GetEngine(ctx).Exec("UPDATE issue SET poster_id = ? WHERE id = ?", 2, pr.IssueID)
	require.NoError(t, err)
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: pr.HeadRepoID})
	head, err := access_model.GetIndividualUserRepoPermission(ctx, repo, nil) // reads only
	require.NoError(t, err)
	member := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	grant(t, pr.BaseRepoID, 4, perm.AccessModeWrite)
	can := func(ctx context.Context) bool {
		return issues_model.CanMaintainerWriteToBranch(ctx, head, pr.HeadBranch, member)
	}
	assert.True(t, can(t.Context()))
	assert.False(t, can(delegated(t, 4, 5)))
	grant(t, pr.BaseRepoID, 5, perm.AccessModeWrite)
	assert.True(t, can(delegated(t, 4, 5)))
}
