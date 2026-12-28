// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package stream

import (
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newReceiver(t *testing.T, ownerID int64) *Receiver {
	r := &Receiver{OwnerID: ownerID, URL: "http://rx.example/a", SecretEncrypted: "x", Actions: "[]", Active: true, CursorSeq: 5}
	require.NoError(t, Insert(t.Context(), r))
	return r
}

func TestAdvanceCursorConditional(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	r := newReceiver(t, 0)
	ok, err := AdvanceCursor(t.Context(), r.ID, 4, map[string]any{"cursor_seq": 9})
	require.NoError(t, err)
	assert.False(t, ok)
	ok, err = AdvanceCursor(t.Context(), r.ID, 5, map[string]any{"cursor_seq": 9, "delivered_events": 2})
	require.NoError(t, err)
	assert.True(t, ok)
	got, err := GetByID(t.Context(), 0, r.ID)
	require.NoError(t, err)
	assert.EqualValues(t, 9, got.CursorSeq)
	assert.EqualValues(t, 2, got.DeliveredEvents)

	_, err = GetByID(t.Context(), 7, r.ID)
	assert.ErrorIs(t, err, util.ErrNotExist)
}

func TestDueIDs(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	_, err := db.GetEngine(t.Context()).Where("1=1").Delete(new(Receiver))
	require.NoError(t, err)
	due := newReceiver(t, 0)
	later := newReceiver(t, 0)
	later.NextAttemptUnix = 200
	paused := newReceiver(t, 3)
	paused.Paused = true
	inactive := newReceiver(t, 3)
	inactive.Active = false
	require.NoError(t, UpdateCols(t.Context(), later, "next_attempt_unix"))
	require.NoError(t, UpdateCols(t.Context(), paused, "paused"))
	require.NoError(t, UpdateCols(t.Context(), inactive, "active"))

	ids, err := DueIDs(t.Context(), 100)
	require.NoError(t, err)
	assert.Equal(t, []int64{due.ID}, ids)
	ids, err = DueIDs(t.Context(), 200)
	require.NoError(t, err)
	assert.ElementsMatch(t, []int64{due.ID, later.ID}, ids)

	n, err := CountByOwner(t.Context(), 3)
	require.NoError(t, err)
	assert.EqualValues(t, 2, n)
	list, total, err := List(t.Context(), 3, db.ListOptions{Page: 1, PageSize: 1})
	require.NoError(t, err)
	assert.EqualValues(t, 2, total)
	assert.Len(t, list, 1)
	require.NoError(t, DeleteByID(t.Context(), due.ID))
	r, err := Load(t.Context(), due.ID)
	require.NoError(t, err)
	assert.Nil(t, r)
}
