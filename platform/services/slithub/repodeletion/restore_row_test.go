// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repodeletion

import (
	"testing"

	"gitea.dev/models/db"
	slithub_repodeletion_model "gitea.dev/models/slithub/repodeletion"
	"gitea.dev/modules/timeutil"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRestoreRowBindsToCheckedRow (H12): a restore bound to the row A the caller checked changes nothing when A was
// replaced by a row B of the same repository (B stays, the repository stays pending); the same call with B restores.
func TestRestoreRowBindsToCheckedRow(t *testing.T) {
	_, owner, _ := prepare(t)
	softDelete(t, owner, 3)
	a, has, err := slithub_repodeletion_model.Get(t.Context(), 3)
	require.NoError(t, err)
	require.True(t, has)
	checked := *a

	require.NoError(t, slithub_repodeletion_model.Delete(t.Context(), 3))
	b := &slithub_repodeletion_model.RepoDeletion{RepoID: 3, DeletedBy: owner.ID, DeletedUnix: checked.DeletedUnix + 5, DueUnix: timeutil.TimeStampNow() + 99999}
	require.NoError(t, db.Insert(t.Context(), b))

	_, err = RestoreRow(t.Context(), owner, &checked)
	require.ErrorIs(t, err, util.ErrNotExist)
	assert.Contains(t, err.Error(), "rule not_pending")
	cur, has, err := slithub_repodeletion_model.Get(t.Context(), 3)
	require.NoError(t, err)
	require.True(t, has)
	assert.Equal(t, *b, *cur)

	// the transaction itself removes only the row it was given
	n, err := slithub_repodeletion_model.DeleteRowCount(t.Context(), &checked)
	require.NoError(t, err)
	assert.Zero(t, n)
	assert.True(t, pending(t, 3))

	_, err = RestoreRow(t.Context(), owner, b) // control
	require.NoError(t, err)
	assert.False(t, pending(t, 3))
}
