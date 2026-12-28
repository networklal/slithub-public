// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package cmd // slithub: BR-IAM-01-005

import (
	"testing"

	"gitea.dev/models/unittest"
	"gitea.dev/modules/slithub/registry"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRestoreSignin(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	instance := registry.Scope{Kind: registry.ScopeInstance}

	err := microcmdAuthRestoreSignin().Run(ctx, []string{"restore-signin", "--username", "user2"})
	assert.ErrorContains(t, err, "permission denied")
	assert.NotEqual(t, registry.ScopeInstance, registry.Resolve(registry.KeyAuthPasswordSigninEnabled, instance).Source)

	require.NoError(t, microcmdAuthRestoreSignin().Run(ctx, []string{"restore-signin", "--username", "user1"}))
	eff := registry.Resolve(registry.KeyAuthPasswordSigninEnabled, instance)
	assert.Equal(t, registry.ScopeInstance, eff.Source)
	assert.Equal(t, true, eff.Value)
}
