// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migrations

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"xorm.io/xorm"
	"xorm.io/xorm/names"
)

func TestV34CreateRunnerAuth(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	x.SetMapper(names.GonicMapper{})
	require.NoError(t, v34CreateRunnerAuth(t.Context(), x))
	require.NoError(t, v34CreateRunnerAuth(t.Context(), x)) // safe to run twice

	ok, err := x.IsTableExist("slithub_runner_auth")
	require.NoError(t, err)
	assert.True(t, ok)
	_, err = x.Insert(&v34RunnerAuth{RunnerID: 1, TokenLastEight: "abcdefgh"})
	require.NoError(t, err)
	_, err = x.Insert(&v34RunnerAuth{RunnerID: 1, TokenLastEight: "12345678"})
	assert.Error(t, err) // one row per runner
}
