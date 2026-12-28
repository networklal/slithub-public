// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package setting

import (
	"context"
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/slithub/registry"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestLoadForCLI (A-26): after initDB a CLI process calls LoadForCLI and a switch stored in the database applies;
// before the settings table exists the load only warns and the defaults apply.
func TestLoadForCLI(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	ctx := t.Context()
	inst := registry.Scope{Kind: registry.ScopeInstance}
	const key = "egress.webhook_enabled"

	registry.Replace(nil) // a fresh CLI process: empty cache
	// the fixture row (models/fixtures/slithub_setting.yml id 1) stores the switch as true at instance scope
	unittest.AssertExistsAndLoadBean(t, &Setting{ScopeKind: string(registry.ScopeInstance), SettingKey: key, Value: "true"})
	LoadForCLI(ctx)
	eff := registry.Resolve(key, inst)
	assert.Equal(t, true, eff.Value)
	assert.Equal(t, registry.ScopeInstance, eff.Source)

	// gitea migrate on a new database: no slithub_setting table yet
	registry.Replace(nil)
	require.NoError(t, db.GetXORMEngineForTesting().DropTables(new(Setting)))
	t.Cleanup(func() { require.NoError(t, db.GetEngine(context.Background()).Sync(new(Setting))) }) // t.Context is done in cleanups
	assert.NotPanics(t, func() { LoadForCLI(ctx) })
	eff = registry.Resolve(key, inst)
	assert.Equal(t, false, eff.Value)
	assert.Equal(t, registry.SourceDefault, eff.Source)
}
