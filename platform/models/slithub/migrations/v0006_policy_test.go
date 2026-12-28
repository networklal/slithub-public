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

func TestV6Policy(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "p.db"))
	require.NoError(t, err)
	defer x.Close()
	require.NoError(t, Migrate(t.Context(), x))
	require.NoError(t, Migrate(t.Context(), x))

	for _, table := range []string{"slithub_git_hook", "slithub_variable_protection"} {
		ok, err := x.IsTableExist(table)
		require.NoError(t, err)
		assert.True(t, ok, table)
	}

	_, err = x.Insert(&v6GitHook{HookType: "pre-receive", Name: "global", Content: "x", Mode: "enforce"})
	require.NoError(t, err)
	_, err = x.Insert(&v6GitHook{HookType: "pre-receive", Name: "global", Content: "y", Mode: "testing"})
	assert.Error(t, err)
	_, err = x.Insert(&v6GitHook{HookType: "update", Name: "global", Content: "y", Mode: "testing"})
	require.NoError(t, err)

	_, err = x.Insert(&v6VariableProtection{VariableID: 7})
	require.NoError(t, err)
	_, err = x.Insert(&v6VariableProtection{VariableID: 7})
	assert.Error(t, err)
}
