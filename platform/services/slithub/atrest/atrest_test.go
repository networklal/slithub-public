// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package atrest

import (
	"strings"
	"testing"

	"gitea.dev/modules/slithub/registry"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func set(disk, backup string) {
	var vs []registry.Value
	if disk != "" {
		vs = append(vs, registry.Value{ScopeKind: registry.ScopeInstance, Key: registry.KeyStorageDiskEncryption, Value: disk})
	}
	if backup != "" {
		vs = append(vs, registry.Value{ScopeKind: registry.ScopeInstance, Key: registry.KeyStorageBackupEncryption, Value: backup})
	}
	registry.Replace(vs)
}

func TestStatus(t *testing.T) {
	t.Cleanup(func() { registry.Replace(nil) })
	for _, c := range []struct {
		name, disk, backup string
		attested           bool
		warnings           int
		contains           string
	}{
		{"default", "", "", false, 2, "unattested"},
		{"both bitlocker", "bitlocker", "bitlocker", true, 0, ""},
		{"one none", "none", "bitlocker", false, 1, "not encrypted"},
		{"mixed", "luks", "unattested", false, 1, "off-disk backup copy is not confirmed"},
	} {
		t.Run(c.name, func(t *testing.T) {
			set(c.disk, c.backup)
			s := Status(t.Context())
			assert.Equal(t, c.attested, s.Attested)
			require.Len(t, s.Items, 2)
			assert.Equal(t, registry.KeyStorageBackupEncryption, s.Items[0].Key)
			assert.Equal(t, registry.KeyStorageDiskEncryption, s.Items[1].Key)
			require.NotNil(t, s.Warnings)
			assert.Len(t, s.Warnings, c.warnings)
			if c.contains != "" {
				assert.True(t, strings.Contains(strings.Join(s.Warnings, "|"), c.contains))
			}
			if c.disk == "" {
				assert.Equal(t, "unattested", s.Items[1].Value)
				assert.Zero(t, s.Items[1].AttestedBy)
				assert.Nil(t, s.Items[1].AttestedAt)
			}
		})
	}
}

func TestStartCheckNeverFails(t *testing.T) {
	t.Cleanup(func() { registry.Replace(nil) })
	for _, v := range []string{"", "none", "bitlocker"} {
		set(v, v)
		assert.NoError(t, StartCheck(t.Context()))
	}
}
