// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package keyusage_test

import (
	"fmt"
	"testing"

	asymkey_model "gitea.dev/models/asymkey"
	"gitea.dev/models/db"
	deploykey_model "gitea.dev/models/deploykey"
	"gitea.dev/models/slithub/keyusage"
	"gitea.dev/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var seq int

func newKey(t *testing.T, ownerID int64) int64 {
	t.Helper()
	seq++
	k := &asymkey_model.PublicKey{OwnerID: ownerID, Name: fmt.Sprintf("k%d", seq), Fingerprint: fmt.Sprintf("SHA256:test%d", seq), Content: "x", Type: asymkey_model.KeyTypeUser}
	require.NoError(t, db.Insert(t.Context(), k))
	return k.ID
}

func TestKeyUsageSetGet(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	a, b := newKey(t, 2), newKey(t, 2)
	u, err := keyusage.Get(ctx, a)
	require.NoError(t, err)
	assert.Equal(t, keyusage.UsageBoth, u)

	require.NoError(t, keyusage.Set(ctx, a, keyusage.UsageBoth))
	assert.False(t, hasUsage(t, a))
	require.NoError(t, keyusage.Set(ctx, a, keyusage.UsageSigning))
	u, err = keyusage.Get(ctx, a)
	require.NoError(t, err)
	assert.Equal(t, keyusage.UsageSigning, u)

	m, err := keyusage.GetMany(ctx, []int64{a, b})
	require.NoError(t, err)
	assert.Equal(t, map[int64]string{a: keyusage.UsageSigning}, m)
}

func TestMaySign(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	auth, sign, both, none := newKey(t, 2), newKey(t, 2), newKey(t, 2), newKey(t, 2)
	require.NoError(t, keyusage.Set(ctx, auth, keyusage.UsageAuthentication))
	require.NoError(t, keyusage.Set(ctx, sign, keyusage.UsageSigning))
	require.NoError(t, keyusage.Set(ctx, both, keyusage.UsageBoth))
	assert.False(t, keyusage.MaySign(ctx, auth))
	assert.True(t, keyusage.MaySign(ctx, sign))
	assert.True(t, keyusage.MaySign(ctx, both))
	assert.True(t, keyusage.MaySign(ctx, none))
}

func TestDeployKeyElsewhere(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	k := newKey(t, 0)
	require.NoError(t, db.Insert(ctx, &deploykey_model.DeployKey{KeyID: k, RepoID: 1, Name: "dk", Fingerprint: "f", Mode: 1}))
	other, err := keyusage.DeployKeyElsewhere(ctx, k, 1)
	require.NoError(t, err)
	assert.False(t, other)
	other, err = keyusage.DeployKeyElsewhere(ctx, k, 2)
	require.NoError(t, err)
	assert.True(t, other)
}

func TestKeyUsageDeleteRows(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	mine, theirs := newKey(t, 2), newKey(t, 4)
	require.NoError(t, keyusage.Set(ctx, mine, keyusage.UsageSigning))
	require.NoError(t, keyusage.Set(ctx, theirs, keyusage.UsageSigning))
	n, err := keyusage.DeleteRows(ctx, 2)
	require.NoError(t, err)
	assert.EqualValues(t, 1, n)
	assert.True(t, hasUsage(t, theirs))
	assert.False(t, hasUsage(t, mine))
}

func TestKeyUsageDeleteOrphans(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	kept := newKey(t, 2)
	require.NoError(t, keyusage.Set(ctx, kept, keyusage.UsageSigning))
	require.NoError(t, db.Insert(ctx, &keyusage.KeyUsage{KeyID: 999999, Usage: keyusage.UsageSigning}))
	require.NoError(t, keyusage.DeleteOrphans(ctx))
	assert.True(t, hasUsage(t, kept))
	assert.False(t, hasUsage(t, 999999))
}

func hasUsage(t *testing.T, keyID int64) bool {
	has, err := db.GetEngine(t.Context()).Where("key_id = ?", keyID).Exist(new(keyusage.KeyUsage))
	require.NoError(t, err)
	return has
}
