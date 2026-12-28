// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package git_test // slithub: BR-GOV-02-008

import (
	"context"
	"testing"

	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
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

func TestListsDelegated(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	member := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	grant(t, 2, 4, perm.AccessModeWrite)
	grant(t, 2, 5, perm.AccessModeWrite)
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 2})
	p, err := access_model.GetIndividualUserRepoPermission(t.Context(), repo, member)
	require.NoError(t, err)
	lists := map[string]func(context.Context, []int64) bool{
		"push": func(ctx context.Context, ids []int64) bool {
			pb := &git_model.ProtectedBranch{RepoID: 2, CanPush: true, EnableWhitelist: true, WhitelistUserIDs: ids}
			return pb.CanUserPush(ctx, member, p)
		},
		"force push": func(ctx context.Context, ids []int64) bool {
			pb := &git_model.ProtectedBranch{RepoID: 2, CanPush: true, CanForcePush: true, EnableForcePushAllowlist: true, ForcePushAllowlistUserIDs: ids}
			return pb.CanUserForcePush(ctx, member, p)
		},
		"merge": func(ctx context.Context, ids []int64) bool {
			pb := &git_model.ProtectedBranch{RepoID: 2, EnableMergeWhitelist: true, MergeWhitelistUserIDs: ids}
			return git_model.IsUserMergeWhitelisted(ctx, pb, member.ID, p)
		},
		"bypass": func(ctx context.Context, ids []int64) bool {
			pb := &git_model.ProtectedBranch{RepoID: 2, EnableBypassAllowlist: true, BypassAllowlistUserIDs: ids}
			return git_model.CanBypassBranchProtection(ctx, pb, member, false)
		},
		"tag": func(ctx context.Context, ids []int64) bool {
			ok, err := git_model.IsUserAllowedModifyTag(ctx, &git_model.ProtectedTag{RepoID: 2, AllowlistUserIDs: ids}, member.ID)
			require.NoError(t, err)
			return ok
		},
	}
	for name, may := range lists {
		assert.False(t, may(delegated(t, 4, 5), []int64{4}), name+": only the member is listed")
		assert.True(t, may(delegated(t, 4, 5), []int64{4, 5}), name+": both are listed")
		assert.True(t, may(t.Context(), []int64{4}), name+": not delegated")
	}
}
