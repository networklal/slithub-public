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

func TestV7Erasure(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "e.db"))
	require.NoError(t, err)
	defer x.Close()
	require.NoError(t, Migrate(t.Context(), x))
	require.NoError(t, Migrate(t.Context(), x))

	for _, table := range []string{"slithub_erasure", "slithub_audit_redaction", "slithub_erased_email"} {
		ok, err := x.IsTableExist(table)
		require.NoError(t, err)
		assert.True(t, ok, table)
	}
	_, err = x.Insert(&v7AuditRedaction{ErasureID: 1, Seq: 1, EventID: 3})
	require.NoError(t, err)
	_, err = x.Insert(&v7AuditRedaction{ErasureID: 1, Seq: 1, EventID: 4})
	assert.Error(t, err)
	_, err = x.Insert(&v7ErasedEmail{EmailEntry: "a"})
	require.NoError(t, err)
	_, err = x.Insert(&v7ErasedEmail{EmailEntry: "a"})
	assert.Error(t, err)
	_, err = x.Insert(&v7Erasure{Kind: "delete", SubjectType: "user", UserID: 2, State: "pending"})
	require.NoError(t, err)
	// a second run changes nothing
	require.NoError(t, Migrate(t.Context(), x))
	n, err := x.Count(&v7Erasure{})
	require.NoError(t, err)
	assert.EqualValues(t, 1, n)
}
