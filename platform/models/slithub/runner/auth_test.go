// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package runner

import (
	"testing"

	"gitea.dev/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAuthRows(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	a, err := GetAuth(ctx, 77)
	require.NoError(t, err)
	assert.Nil(t, a)

	require.NoError(t, SaveAuth(ctx, &Auth{RunnerID: 77, TokenLastEight: "abcdefgh", CreatedBy: 1, CreatedUnix: 5}))
	require.NoError(t, SaveAuth(ctx, &Auth{RunnerID: 78, TokenLastEight: "zzzzzzzz"}))
	require.NoError(t, SaveAuth(ctx, &Auth{RunnerID: 77, TokenLastEight: "12345678", CreatedBy: 1, CreatedUnix: 5, RotatedUnix: 9}))

	a, err = GetAuth(ctx, 77)
	require.NoError(t, err)
	assert.Equal(t, "12345678", a.TokenLastEight)
	assert.EqualValues(t, 9, a.RotatedUnix)

	rows, err := FindAuthByLastEight(ctx, "12345678")
	require.NoError(t, err)
	require.Len(t, rows, 1)
	assert.EqualValues(t, 77, rows[0].RunnerID)
	other, err := GetAuth(ctx, 78)
	require.NoError(t, err)
	assert.Equal(t, "zzzzzzzz", other.TokenLastEight) // the update touched only its own row

	require.NoError(t, DeleteAuth(ctx, 77))
	a, err = GetAuth(ctx, 77)
	require.NoError(t, err)
	assert.Nil(t, a)
}
