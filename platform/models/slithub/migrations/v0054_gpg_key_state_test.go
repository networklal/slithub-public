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

func TestV54CreateGPGKeyState(t *testing.T) {
	x, err := xorm.NewEngine("sqlite3", "file:"+filepath.Join(t.TempDir(), "s.db"))
	require.NoError(t, err)
	defer x.Close()
	x.SetMapper(names.GonicMapper{})
	require.NoError(t, v54CreateGPGKeyState(t.Context(), x))
	require.NoError(t, v54CreateGPGKeyState(t.Context(), x)) // safe to run twice

	for _, bean := range []any{new(v54GPGKeyRevocation), new(v54GPGVerifiedObject)} {
		n, err := x.Count(bean)
		require.NoError(t, err)
		assert.Zero(t, n)
	}
	_, err = x.Insert(&v54GPGKeyRevocation{PrimaryKeyID: "A", KeyID: "B"})
	require.NoError(t, err)
	_, err = x.Insert(&v54GPGKeyRevocation{PrimaryKeyID: "C", KeyID: "B"})
	require.NoError(t, err, "the pair is unique, not the key ID")
	_, err = x.Insert(&v54GPGKeyRevocation{PrimaryKeyID: "A", KeyID: "B"})
	assert.Error(t, err, "unique pair")
	_, err = x.Insert(&v54GPGVerifiedObject{KeyID: "A", ObjectID: "o"})
	require.NoError(t, err)
	_, err = x.Insert(&v54GPGVerifiedObject{KeyID: "A", ObjectID: "o"})
	assert.Error(t, err, "unique key and object")
}
