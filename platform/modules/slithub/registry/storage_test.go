// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStorageEntries(t *testing.T) {
	for _, key := range []string{KeyStorageDiskEncryption, KeyStorageBackupEncryption} {
		e, ok := Lookup(key)
		require.True(t, ok, key)
		assert.Equal(t, TypeString, e.Type)
		assert.Equal(t, "unattested", e.Default())
		assert.Equal(t, []string{"unattested", "bitlocker", "luks", "none"}, e.Enum)
		assert.Equal(t, []ScopeKind{ScopeInstance}, e.Scopes)
		assert.True(t, e.AdminOnly)
		assert.False(t, e.Lockable)
		assert.Empty(t, e.IniKey)
		_, err := Validate(e, ScopeInstance, "aes")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "rule enum")
		_, err = Validate(e, ScopeInstance, "bitlocker")
		assert.NoError(t, err)
	}
}
