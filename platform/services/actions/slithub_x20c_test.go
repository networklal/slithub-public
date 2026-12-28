// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package actions // slithub: NFR-017

import (
	"testing"

	actions_model "gitea.dev/models/actions"
	"gitea.dev/models/unittest"
	"gitea.dev/modules/slithub/registry"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSlithubHeldPickIsThrottled (A-421 findings 32 and 39): a held runner is not told that nothing is waiting.
func TestSlithubHeldPickIsThrottled(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyActionsRunnerRegistrationEnabled, Value: false}})
	t.Cleanup(func() { registry.Replace(nil) }) // A-88

	task, ok, throttled, err := TryPickTask(t.Context(), &actions_model.ActionRunner{})
	require.NoError(t, err)
	assert.Nil(t, task)
	assert.False(t, ok)
	assert.True(t, throttled)
}
