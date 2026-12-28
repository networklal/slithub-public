// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package lfs // slithub: BR-IAM-06-029

import (
	"strings"
	"testing"
	"time"

	"gitea.dev/models/db"
	perm_model "gitea.dev/models/perm"
	repo_model "gitea.dev/models/repo"
	slithub_ssoenforce_model "gitea.dev/models/slithub/ssoenforce"
	"gitea.dev/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestJWTRefusedAfterRevocation: BR-IAM-06-029 an LFS JWT minted before a revocation of its user is refused; one
// minted after it and another user's pass (contract X16 4.7, D-128).
func TestJWTRefusedAfterRevocation(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	repo1 := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1}) // user 2's
	repo3 := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 3}) // org 3; users 2 and 4 read it
	now := time.Now().Unix()
	revoke := func(owner, uid, cred, at int64) {
		require.NoError(t, db.Insert(ctx, &slithub_ssoenforce_model.Revocation{OwnerID: owner, Kind: slithub_ssoenforce_model.KindToken, CredentialID: cred, UserID: uid, RevokedUnix: at}))
	}
	check := func(uid int64, repo *repo_model.Repository) error {
		bearer, err := GetLFSAuthTokenWithBearer(AuthTokenOptions{Op: "download", UserID: uid, RepoID: repo.ID})
		require.NoError(t, err)
		_, err = handleLFSToken(ctx, strings.TrimPrefix(bearer, "Bearer "), repo, perm_model.AccessModeRead)
		return err
	}
	require.NoError(t, check(2, repo1), "control: no revocation")

	revoke(0, 2, 9701, now+5) // revoked after the mint
	assert.Error(t, check(2, repo1), "minted then revoked: refused")

	revoke(0, 4, 9702, now-100)
	assert.NoError(t, check(4, repo3), "minted after the revocation: accepted")

	require.NoError(t, unittest.PrepareTestDatabase())
	revoke(3, 2, 9703, now+5) // an organisation-scope revocation at org 3
	assert.Error(t, check(2, repo3), "refused for a repository of owner 3")
	assert.NoError(t, check(2, repo1), "accepted for another owner")
	assert.NoError(t, check(4, repo3), "another user: accepted")
}
