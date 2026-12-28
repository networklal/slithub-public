// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package policy

import (
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/models/unittest"
	"gitea.dev/models/webhook"
	"gitea.dev/modules/slithub/registry"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTokenPolicyEnforced(t *testing.T) {
	t.Cleanup(func() { registry.Replace(nil) })
	registry.Replace(nil)
	assert.False(t, TokenPolicyEnforced(3))
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyActionsEnforceTokenPolicy, Value: true}})
	assert.True(t, TokenPolicyEnforced(3))
	registry.Replace([]registry.Value{
		{ScopeKind: registry.ScopeInstance, Key: registry.KeyActionsEnforceTokenPolicy, Value: true},
		{ScopeKind: registry.ScopeOrg, ScopeID: 3, Key: registry.KeyActionsEnforceTokenPolicy, Value: false},
	})
	assert.False(t, TokenPolicyEnforced(3))
	assert.True(t, TokenPolicyEnforced(2))
}

func TestWebhookTypeAllowed(t *testing.T) {
	t.Cleanup(func() { registry.Replace(nil) })
	registry.Replace(nil)
	assert.True(t, WebhookTypeAllowed("gitea"))
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyWebhookAllowedTypes, Value: "slack,discord"}})
	assert.False(t, WebhookTypeAllowed("gitea"))
	assert.True(t, WebhookTypeAllowed("discord"))
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyWebhookAllowedTypes, Value: ""}})
	assert.False(t, WebhookTypeAllowed("slack"))
}

func TestCustomIntegrationRepos(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	_, err := db.GetEngine(ctx).Where("1=1").Delete(new(webhook.Webhook))
	require.NoError(t, err)
	hook := func(repoID int64, typ, url string) {
		require.NoError(t, db.Insert(ctx, &webhook.Webhook{RepoID: repoID, Type: typ, URL: url, HTTPMethod: "POST", ContentType: webhook.ContentTypeJSON, Events: `{"push_only":true}`, IsActive: true}))
	}
	hook(0, "gitea", "http://default.example/in") // default webhook
	hook(1, "gitea", "http://default.example/in") // copy of the default: omitted
	hook(2, "gitea", "http://default.example/in")
	hook(2, "slack", "http://extra.example/in") // extra hook: listed
	hook(3, "gitea", "http://other.example/in") // differs: listed

	ids, total, err := CustomIntegrationRepos(ctx, "", db.ListOptions{Page: 1, PageSize: 10})
	require.NoError(t, err)
	assert.EqualValues(t, 2, total)
	assert.Equal(t, []int64{3, 2}, ids)

	ids, total, err = CustomIntegrationRepos(ctx, "slack", db.ListOptions{Page: 1, PageSize: 10})
	require.NoError(t, err)
	assert.EqualValues(t, 1, total)
	assert.Equal(t, []int64{2}, ids)

	ids, total, err = CustomIntegrationRepos(ctx, "", db.ListOptions{Page: 2, PageSize: 1})
	require.NoError(t, err)
	assert.EqualValues(t, 2, total)
	assert.Equal(t, []int64{2}, ids)
}
