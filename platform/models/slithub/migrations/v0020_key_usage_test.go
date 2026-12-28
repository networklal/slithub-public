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

func TestV20CreateKeyUsage(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	require.NoError(t, Migrate(t.Context(), x))
	require.NoError(t, Migrate(t.Context(), x))
	require.NoError(t, v20CreateKeyUsage(t.Context(), x))

	ok, err := x.IsTableExist("slithub_key_usage")
	require.NoError(t, err)
	assert.True(t, ok)
	_, err = x.Insert(&v20KeyUsage{KeyID: 1, Usage: "signing"})
	require.NoError(t, err)
	_, err = x.Insert(&v20KeyUsage{KeyID: 1, Usage: "authentication"})
	assert.Error(t, err)
}
