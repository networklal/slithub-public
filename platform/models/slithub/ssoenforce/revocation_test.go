// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ssoenforce

import (
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The scan of access_token and public_key in RevokeCredentials is covered by the ssoadmin tests: this package cannot
// import the upstream models that register those tables (import cycle through the erasure cleaner).

// prepareRevocations loads the fixtures and empties the tables the fixtures do not cover.
func prepareRevocations(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	for _, bean := range []any{new(Revocation), new(Authorization)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
}

func revoke(t *testing.T, owner int64, kind string, id, uid, by int64, fp string) {
	require.NoError(t, db.Insert(t.Context(), &Revocation{OwnerID: owner, Kind: kind, CredentialID: id, UserID: uid, Fingerprint: fp, RevokedBy: by, RevokedUnix: 1}))
}

func TestRevocationInsertAndIsRevoked(t *testing.T) {
	prepareRevocations(t)
	ctx := t.Context()
	revoke(t, 0, KindToken, 10, 2, 1, "")
	revoke(t, 0, KindSSHKey, 11, 2, 1, "SHA256:s41-k")
	revoke(t, 3, KindToken, 12, 2, 1, "")
	assert.Error(t, db.Insert(ctx, &Revocation{OwnerID: 0, Kind: KindToken, CredentialID: 10, UserID: 2, RevokedUnix: 2}), "one row per unit, kind and credential")

	for _, c := range []struct {
		owners []int64
		kind   string
		id     int64
		fp     string
		want   bool
	}{
		{[]int64{0}, KindToken, 10, "", true},
		{[]int64{0}, KindSSHKey, 10, "", false},
		{[]int64{3}, KindToken, 10, "", false},
		{[]int64{0}, KindSSHKey, 11, "", true},
		{[]int64{0}, KindSSHKey, 999, "SHA256:s41-k", true}, // a re-added key matches by fingerprint
		{[]int64{0}, KindToken, 12, "", false},
		{[]int64{3, 1}, KindToken, 12, "", true},
		{nil, KindToken, 10, "", false},
	} {
		ok, err := IsRevoked(ctx, c.owners, c.kind, c.id, c.fp)
		require.NoError(t, err)
		assert.Equal(t, c.want, ok, "%v %s %d %s", c.owners, c.kind, c.id, c.fp)
	}

	rows, total, err := ListRevocations(ctx, 0, 2, KindToken, db.ListOptions{Page: 1, PageSize: 50})
	require.NoError(t, err)
	assert.EqualValues(t, 1, total)
	assert.EqualValues(t, 10, rows[0].CredentialID)
	_, total, err = ListRevocations(ctx, 0, 0, "", db.ListOptions{Page: 1, PageSize: 1})
	require.NoError(t, err)
	assert.EqualValues(t, 2, total)

	_, _, none, err := RevokeCredentials(ctx, 0, 1, KindToken, []int64{})
	require.NoError(t, err)
	assert.Empty(t, none, "an empty member list revokes nothing")
}

func TestInsertAuthorizationRefusesRevoked(t *testing.T) {
	prepareRevocations(t)
	ctx := t.Context()
	revoke(t, 3, KindToken, 20, 2, 1, "")
	_, err := InsertAuthorization(ctx, &Authorization{OwnerID: 3, UserID: 2, Kind: KindToken, CredentialID: 20, CreatedBy: 2})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "sso: rule sso_revoked")
	created, err := InsertAuthorization(ctx, &Authorization{OwnerID: 6, UserID: 2, Kind: KindToken, CredentialID: 20, CreatedBy: 2})
	require.NoError(t, err)
	assert.True(t, created, "another organisation is not affected")
	revoke(t, 0, KindToken, 21, 2, 1, "")
	_, err = InsertAuthorization(ctx, &Authorization{OwnerID: 6, UserID: 2, Kind: KindToken, CredentialID: 21, CreatedBy: 2})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "revoked for the instance")
}

func TestDeleteUserRowsRevocations(t *testing.T) {
	prepareRevocations(t)
	ctx := t.Context()
	revoke(t, 0, KindToken, 30, 4, 1, "")
	revoke(t, 0, KindToken, 31, 5, 4, "")
	_, err := DeleteUserRows(ctx, 4)
	require.NoError(t, err)
	n, err := db.GetEngine(ctx).Where("user_id = ?", 4).Count(new(Revocation))
	require.NoError(t, err)
	assert.Zero(t, n)
	r := &Revocation{}
	has, err := db.GetEngine(ctx).Where("user_id = ?", 5).Get(r)
	require.NoError(t, err)
	require.True(t, has)
	assert.Zero(t, r.RevokedBy, "the actor column is cleared")
}
