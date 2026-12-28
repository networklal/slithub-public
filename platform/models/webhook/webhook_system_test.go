// Copyright 2017 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package webhook

import (
	"testing"

	"gitea.dev/models/unittest"
	"gitea.dev/modules/optional"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"xorm.io/builder" // slithub: 0016
)

func TestListSystemWebhookOptions(t *testing.T) {
	hookSystem := unittest.AssertExistsAndLoadBean(t, &Webhook{}, builder.Eq{"is_system_webhook": true})                                // slithub: 0016
	hookDefault := unittest.AssertExistsAndLoadBean(t, &Webhook{}, builder.Eq{"is_system_webhook": false, "repo_id": 0, "owner_id": 0}) // slithub: 0016
	opts := ListSystemWebhookOptions{IsSystem: optional.None[bool]()}
	hooks, _, err := GetGlobalWebhooks(t.Context(), &opts)
	require.NoError(t, err)
	require.Len(t, hooks, 2)
	assert.Equal(t, hookSystem.ID, hooks[0].ID)
	assert.Equal(t, hookDefault.ID, hooks[1].ID)

	opts.IsSystem = optional.Some(true)
	hooks, _, err = GetGlobalWebhooks(t.Context(), &opts)
	require.NoError(t, err)
	require.Len(t, hooks, 1)
	assert.Equal(t, hookSystem.ID, hooks[0].ID)

	opts.IsSystem = optional.Some(false)
	hooks, _, err = GetGlobalWebhooks(t.Context(), &opts)
	require.NoError(t, err)
	require.Len(t, hooks, 1)
	assert.Equal(t, hookDefault.ID, hooks[0].ID)
}
