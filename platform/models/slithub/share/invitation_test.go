// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package share

import (
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestClaimSignup(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	row := func(signup int) *Invitation {
		inv := &Invitation{Kind: KindRepo, RepoID: 1, Email: "claim@example.com", Signup: signup}
		require.NoError(t, db.Insert(t.Context(), inv))
		return inv
	}
	claim := func(id int64) bool {
		ok, err := ClaimSignup(t.Context(), id)
		require.NoError(t, err)
		return ok
	}
	signupOf := func(id int64) int {
		inv, err := GetInvitationByID(t.Context(), id)
		require.NoError(t, err)
		require.NotNil(t, inv)
		return inv.Signup
	}

	open := row(SignupOpen)
	assert.True(t, claim(open.ID))
	assert.Equal(t, SignupUsed, signupOf(open.ID))
	assert.False(t, claim(open.ID), "one use")

	none := row(SignupNone)
	assert.False(t, claim(none.ID))
	assert.Equal(t, SignupNone, signupOf(none.ID))

	gone := row(SignupOpen)
	require.NoError(t, DeleteInvitation(t.Context(), gone.ID))
	assert.False(t, claim(gone.ID))
}
