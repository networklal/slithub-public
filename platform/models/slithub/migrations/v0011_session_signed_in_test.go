// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"xorm.io/xorm"
)

func TestV11SessionSignedIn(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	require.NoError(t, v8CreateSignin(t.Context(), x))
	_, err = x.Insert(&v8Session{UserID: 1, IP: "127.0.0.1"})
	require.NoError(t, err)

	require.NoError(t, v11SessionSignedIn(t.Context(), x))
	require.NoError(t, v11SessionSignedIn(t.Context(), x), "safe twice")
	var rows []sessionV11
	require.NoError(t, x.Find(&rows))
	require.Len(t, rows, 1)
	assert.NotZero(t, rows[0].SignedInUnix)
	assert.Equal(t, rows[0].CreatedUnix, rows[0].SignedInUnix, "existing rows take their creation time")
}
