// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package access_test // slithub: BR-GOV-02-008

import (
	"context"
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/organization"
	"gitea.dev/models/perm"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unit"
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

func TestGetDoerRepoPermissionDelegated(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 2}) // private, of user2
	user := func(id int64) *user_model.User { return unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: id}) }
	grant(t, repo.ID, 4, perm.AccessModeAdmin)
	grant(t, repo.ID, 5, perm.AccessModeRead)
	get := func(ctx context.Context, uid int64) access_model.Permission {
		p, err := access_model.GetDoerRepoPermission(ctx, repo, user(uid))
		require.NoError(t, err)
		return p
	}
	p := get(delegated(t, 4, 5), 4)
	assert.Equal(t, perm.AccessModeRead, p.AccessMode)
	assert.Equal(t, perm.AccessModeRead, p.UnitAccessMode(unit.TypeCode))
	assert.Equal(t, perm.AccessModeAdmin, get(t.Context(), 4).AccessMode, "not delegated")
	assert.Equal(t, perm.AccessModeOwner, get(delegated(t, 4, 5), 2).AccessMode, "another user than the member")
	assert.Equal(t, perm.AccessModeOwner, get(delegated(t, 2, 5), 2).AccessMode, "the member's own repository")
	_, err := access_model.GetDoerRepoPermission(delegated(t, 4, 999999), repo, user(4))
	assert.Error(t, err, "no row of the service account")
}

func TestIsUserRepoAdminDelegated(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 2})
	member := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 4})
	grant(t, repo.ID, 4, perm.AccessModeAdmin)
	grant(t, repo.ID, 5, perm.AccessModeWrite)
	assert.True(t, access_model.IsUserRepoAdmin(t.Context(), repo, member))
	assert.False(t, access_model.IsUserRepoAdmin(delegated(t, 4, 5), repo, member))
	grant(t, repo.ID, 5, perm.AccessModeAdmin)
	assert.True(t, access_model.IsUserRepoAdmin(delegated(t, 4, 5), repo, member))
}

func TestDangerZoneDelegated(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3}) // of org3, owned by user2
	member := unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
	p, err := access_model.GetIndividualUserRepoPermission(t.Context(), repo, member)
	require.NoError(t, err)
	assert.True(t, access_model.CanDoerManageRepoDangerZone(t.Context(), member, repo, &p))
	assert.False(t, access_model.CanDoerManageRepoDangerZone(delegated(t, 2, 5), member, repo, &p))
	require.NoError(t, db.Insert(t.Context(), &organization.TeamUser{OrgID: 3, TeamID: 1, UID: 5}))
	require.NoError(t, db.Insert(t.Context(), &organization.OrgUser{OrgID: 3, UID: 5}))
	assert.True(t, access_model.CanDoerManageRepoDangerZone(delegated(t, 2, 5), member, repo, &p))
}
