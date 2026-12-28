// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package lfs // slithub: BR-IAM-03-008

import (
	"context"
	"net/http"
	"testing"

	repo_model "gitea.dev/models/repo"
	slithub_ssoenforce_model "gitea.dev/models/slithub/ssoenforce"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	lfs_module "gitea.dev/modules/lfs"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestLFSRefusesSSOEnforcedOwner: Git LFS over HTTPS honours SSO enforcement like Git over HTTPS (X12a 4.1): a member
// without an SSO session or an authorized credential is refused on the batch path and on the lock endpoints.
func TestLFSRefusesSSOEnforcedOwner(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	repo3 := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	run := func() (*repo_model.Repository, int, string, string, bool) {
		ctx, resp := contexttest.MockContext(t, "org3/repo3.git/info/lfs/objects/batch")
		ctx.Doer = unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: 2})
		ctx.IsSigned = true
		got := getAuthenticatedRepository(ctx, &requestContext{User: "org3", Repo: "repo3"}, false)
		ctx2, _ := contexttest.MockContext(t, "org3/repo3.git/info/lfs/locks")
		ctx2.Doer = ctx.Doer
		ctx2.IsSigned = true
		return got, resp.Code, resp.Body.String(), resp.Header().Get("Content-Type"), authenticate(ctx2, repo3, "", true, false)
	}

	// control: no enforcement row
	got, code, _, _, ok := run()
	assert.NotNil(t, got)
	assert.Equal(t, http.StatusOK, code)
	assert.True(t, ok)

	require.NoError(t, slithub_ssoenforce_model.InsertEnforcement(t.Context(), 3, 1))
	t.Cleanup(func() {
		require.NoError(t, slithub_ssoenforce_model.DeleteEnforcement(context.Background(), 3)) // t.Context is done in Cleanup
		slithub_ssoenforce_model.ResetCache()
	})
	slithub_ssoenforce_model.ResetCache()
	got, code, body, ct, ok := run()
	assert.Nil(t, got)
	assert.Equal(t, http.StatusForbidden, code)
	assert.Contains(t, body, `"message":`)
	assert.Contains(t, body, "sso_enforce")
	assert.Equal(t, lfs_module.MediaType, ct)
	assert.False(t, ok, "the lock endpoints refuse it too")
}

// TestLFSJWTRefusesSSOEnforcedOwner: the JWT minted by git-lfs-authenticate carries no credential ID, so under SSO
// enforcement it needs an active SSO session row (contract X13 4.19, A-145 (3)).
func TestLFSJWTRefusesSSOEnforcedOwner(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	repo3 := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3})
	bearer, err := GetLFSAuthTokenWithBearer(AuthTokenOptions{Op: "download", UserID: 2, RepoID: repo3.ID})
	require.NoError(t, err)
	check := func() bool {
		ctx, _ := contexttest.MockContext(t, "org3/repo3.git/info/lfs/objects/batch")
		return authenticate(ctx, repo3, bearer, true, false)
	}
	assert.True(t, check(), "control: no enforcement row")

	require.NoError(t, slithub_ssoenforce_model.InsertEnforcement(t.Context(), 3, 1))
	t.Cleanup(func() {
		require.NoError(t, slithub_ssoenforce_model.DeleteEnforcement(context.Background(), 3))
		slithub_ssoenforce_model.ResetCache()
	})
	slithub_ssoenforce_model.ResetCache()
	assert.False(t, check(), "BR-IAM-03-008 an LFS JWT without an SSO session is refused")
}

// TestLFSUnreadableRepoAnswersAsUpstream: under SSO enforcement a member who cannot read the repository gets the
// upstream requireAuth 401 without the SSO text; a reader without SSO gets the 403 with the message (contract X16 4.1).
func TestLFSUnreadableRepoAnswersAsUpstream(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	require.NoError(t, slithub_ssoenforce_model.InsertEnforcement(t.Context(), 3, 1))
	t.Cleanup(func() {
		require.NoError(t, slithub_ssoenforce_model.DeleteEnforcement(context.Background(), 3))
		slithub_ssoenforce_model.ResetCache()
	})
	slithub_ssoenforce_model.ResetCache()
	run := func(uid int64) (*repo_model.Repository, int, string, string) {
		ctx, resp := contexttest.MockContext(t, "org3/repo3.git/info/lfs/objects/batch")
		ctx.Doer = unittest.AssertExistsAndLoadBean(t, &user_model.User{ID: uid})
		ctx.IsSigned = true
		got := getAuthenticatedRepository(ctx, &requestContext{User: "org3", Repo: "repo3"}, false)
		return got, resp.Code, resp.Body.String(), resp.Header().Get("WWW-Authenticate")
	}

	// user 28 is a member of org 3 only through team 12, which has no repositories
	got, code, body, auth := run(28)
	assert.Nil(t, got)
	assert.Equal(t, http.StatusUnauthorized, code)
	assert.NotEmpty(t, auth)
	assert.NotContains(t, body, "sso")

	got, code, body, _ = run(2)
	assert.Nil(t, got)
	assert.Equal(t, http.StatusForbidden, code)
	assert.Contains(t, body, "sso_enforce")
}
