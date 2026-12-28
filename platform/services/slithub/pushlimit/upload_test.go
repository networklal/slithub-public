// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package pushlimit

import (
	"testing"

	"gitea.dev/models/unittest"
	"gitea.dev/modules/slithub/registry"

	_ "gitea.dev/models"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	unittest.MainTest(m)
}

func TestCapBytes(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	ctx := t.Context()
	registry.Replace(nil)
	assert.Equal(t, int64(50<<20), CapBytes(ctx, 1, 50<<20), "push.file_block_mb default")
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyPushFileBlockMB, Value: int64(1)}})
	assert.Equal(t, int64(mebibyte), CapBytes(ctx, 1, 50<<20), "the smaller of the two")
	assert.Equal(t, int64(512), CapBytes(ctx, 1, 512), "upstream smaller")
	assert.Equal(t, int64(50<<20), CapBytes(ctx, 424242, 50<<20), "a scope error keeps the upstream value")
	assert.Equal(t, "file: rule push.file_block_mb: the file is larger than 1 MiB", UploadRefusal(ctx, 1))
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyPushFileBlockMB, Value: int64(0)}})
	assert.Equal(t, int64(50<<20), CapBytes(ctx, 1, 50<<20), "0 is off")
}
