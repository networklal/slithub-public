// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package erasure_test

import (
	"strings"
	"testing"

	"gitea.dev/models/db"
	erasure_model "gitea.dev/models/slithub/erasure"
	"gitea.dev/models/slithub/gpgkeystate"
	"gitea.dev/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// BR-REPO-06-027: a revocation outlives the account, the verification records (they hold an e-mail) do not.
func TestCleanerGPGKeyState(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	p := strings.Repeat("E", 16)
	_, err := gpgkeystate.Revoke(t.Context(), 2, p, []string{p})
	require.NoError(t, err)
	gpgkeystate.Record(t.Context(), gpgkeystate.VerifiedObject{KeyID: p, PrimaryKeyID: p, OwnerID: 2, ObjectID: "a"})
	gpgkeystate.Record(t.Context(), gpgkeystate.VerifiedObject{KeyID: p, PrimaryKeyID: p, OwnerID: 4, ObjectID: "b"})
	_, err = erasure_model.RunCleaners(t.Context(), 2)
	require.NoError(t, err)

	rev := unittest.AssertExistsAndLoadBean(t, &gpgkeystate.Revocation{PrimaryKeyID: p})
	assert.Zero(t, rev.OwnerID)
	ok, err := gpgkeystate.IsRevoked(t.Context(), p, p)
	require.NoError(t, err)
	assert.True(t, ok)
	var left []gpgkeystate.VerifiedObject
	require.NoError(t, db.GetEngine(t.Context()).Find(&left))
	require.Len(t, left, 1)
	assert.EqualValues(t, 4, left[0].OwnerID)
}
