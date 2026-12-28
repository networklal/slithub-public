// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package gpgkeystate

import (
	"context"
	"strings"
	"sync"
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/unittest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// key IDs are CHAR(16): PostgreSQL pads shorter values
var (
	idP = strings.Repeat("A", 16)
	idQ = strings.Repeat("B", 16)
	idS = strings.Repeat("C", 16)
	idT = strings.Repeat("D", 16)
)

func prepare(t *testing.T) {
	t.Helper()
	require.NoError(t, unittest.PrepareTestDatabase())
	for _, bean := range []any{new(Revocation), new(VerifiedObject)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
}

func TestRevokeAndLookup(t *testing.T) {
	prepare(t)
	got, err := Revoke(t.Context(), 2, idP, []string{idS})
	require.NoError(t, err)
	assert.Equal(t, []string{idS}, got)
	for _, c := range []struct {
		p, k string
		want bool
	}{{idP, idS, true}, {idP, idP, false}, {idQ, idS, false}} {
		ok, err := IsRevoked(t.Context(), c.p, c.k)
		require.NoError(t, err)
		assert.Equal(t, c.want, ok, c)
	}
	got, err = Revoke(t.Context(), 4, idP, []string{idS, idP, idP})
	require.NoError(t, err)
	assert.Equal(t, []string{idP}, got, "only the missing pair")
	ok, err := IsRevoked(t.Context(), idP, idT)
	require.NoError(t, err)
	assert.True(t, ok, "(P, P) revokes every key under P")
	ids, err := RevokedPrimaries(t.Context(), []string{idP, idS})
	require.NoError(t, err)
	assert.Equal(t, map[string]bool{idP: true}, ids)
}

func TestRevokeIdempotent(t *testing.T) {
	prepare(t)
	_, err := Revoke(t.Context(), 2, idP, []string{idS})
	require.NoError(t, err)
	got, err := Revoke(t.Context(), 4, idP, []string{idS})
	require.NoError(t, err)
	assert.Empty(t, got)
	got, err = Revoke(t.Context(), 4, idP, []string{idS, idT})
	require.NoError(t, err)
	assert.Equal(t, []string{idT}, got)
	var row Revocation
	has, err := db.GetEngine(t.Context()).Where("primary_key_id = ? AND key_id = ?", idP, idS).Get(&row)
	require.NoError(t, err)
	require.True(t, has)
	assert.EqualValues(t, 2, row.OwnerID, "the first row is left as it is")
}

func TestIsRevokedError(t *testing.T) {
	prepare(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := IsRevoked(ctx, idP, idP)
	assert.Error(t, err)
}

var row = VerifiedObject{KeyID: "K", PrimaryKeyID: "K", OwnerID: 2, ObjectID: "o", Email: "a@example.com"}

func rows(t *testing.T) int64 {
	t.Helper()
	n, err := db.GetEngine(t.Context()).Count(new(VerifiedObject))
	require.NoError(t, err)
	return n
}

func TestRecordUnique(t *testing.T) {
	prepare(t)
	Record(t.Context(), row)
	Record(t.Context(), row)
	assert.EqualValues(t, 1, rows(t))
}

func TestRecordConcurrent(t *testing.T) {
	prepare(t)
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() { Record(t.Context(), row) })
	}
	wg.Wait()
	assert.EqualValues(t, 1, rows(t))
}

func TestRecordInTransaction(t *testing.T) {
	prepare(t)
	require.NoError(t, db.WithTx(t.Context(), func(ctx context.Context) error {
		Record(ctx, row)
		return nil
	}))
	assert.Zero(t, rows(t))
}
