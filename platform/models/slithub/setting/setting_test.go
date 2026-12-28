// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package setting

import (
	"testing"

	"gitea.dev/models/unittest"
	"gitea.dev/modules/slithub/registry"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUpsertLoadDelete(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	ctx := t.Context()
	inst := registry.Scope{Kind: registry.ScopeInstance}

	s := &Setting{ScopeKind: string(registry.ScopeInstance), SettingKey: registry.KeyRepoMaxCreation, Value: "3", UpdatedBy: 1}
	require.NoError(t, Upsert(ctx, s))
	require.NoError(t, Upsert(ctx, &Setting{ScopeKind: string(registry.ScopeInstance), SettingKey: "gone.key", Value: "1"}))
	require.NoError(t, Load(ctx))
	assert.Equal(t, int64(3), registry.Int(registry.KeyRepoMaxCreation, inst))

	s.Value = "4"
	require.NoError(t, Upsert(ctx, s))
	got, ok, err := Get(ctx, registry.ScopeInstance, 0, registry.KeyRepoMaxCreation)
	require.NoError(t, err)
	require.True(t, ok)
	assert.Equal(t, "4", got.Value)

	require.NoError(t, Delete(ctx, registry.ScopeInstance, 0, registry.KeyRepoMaxCreation))
	require.NoError(t, Load(ctx))
	assert.Equal(t, registry.SourceDefault, registry.Resolve(registry.KeyRepoMaxCreation, inst).Source)
}
