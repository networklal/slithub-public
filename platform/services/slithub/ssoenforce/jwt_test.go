// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ssoenforce

import (
	"testing"

	"gitea.dev/models/db"
	slithub_ssoenforce_model "gitea.dev/models/slithub/ssoenforce"
	"gitea.dev/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRevokedSinceJWT: BR-IAM-06-029 a registry or LFS JWT minted before a revocation of its user is refused
// (contract X16 4.7, D-128).
func TestRevokedSinceJWT(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	const at = int64(1_800_000_000)
	revoke := func(owner, cred int64) {
		require.NoError(t, db.Insert(ctx, &slithub_ssoenforce_model.Revocation{OwnerID: owner, Kind: slithub_ssoenforce_model.KindToken, CredentialID: cred, UserID: 2, RevokedUnix: at}))
	}
	assert.False(t, RevokedJWT(ctx, 2, at-10, 0), "no revocation")

	revoke(0, 9501)
	assert.True(t, RevokedJWT(ctx, 2, at-10, 0), "minted before the revocation")
	assert.True(t, RevokedJWT(ctx, 2, at, 0), "minted in the second of the revocation")
	assert.False(t, RevokedJWT(ctx, 2, at+10, 0), "minted after the revocation")
	assert.False(t, RevokedJWT(ctx, 4, at-10, 0), "another user")

	require.NoError(t, unittest.PrepareTestDatabase())
	revoke(org3, 9502)
	assert.False(t, RevokedJWT(ctx, 2, at-10, 0), "an organisation-scope revocation leaves an instance-scope check alone")
	assert.True(t, RevokedJWT(ctx, 2, at-10, org3), "it refuses an LFS check of owner 3")
	assert.False(t, RevokedJWT(ctx, 2, at-10, 2), "and not of another owner")
}
