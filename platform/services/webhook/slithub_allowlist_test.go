// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package webhook

import (
	"testing"

	"gitea.dev/models/db"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	webhook_model "gitea.dev/models/webhook"
	"gitea.dev/modules/slithub/registry"
	api "gitea.dev/modules/structs"
	webhook_module "gitea.dev/modules/webhook"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// BR-ADMIN-03-042 #3: an integration type outside webhook.allowed_types stops running,
// including the test-delivery button and redelivery.
func TestBlockedTypeTestDeliveryAndReplay(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(func() { registry.Replace(nil) })
	registry.Replace(nil)

	repo := unittest.AssertExistsAndLoadBean(t, &repo_model.Repository{ID: 1})
	hook := &webhook_model.Webhook{
		RepoID:      repo.ID,
		URL:         "http://localhost/slithub-allowlist-test",
		ContentType: webhook_model.ContentTypeJSON,
		IsActive:    true,
		Type:        webhook_module.GITEA,
	}
	require.NoError(t, db.Insert(t.Context(), hook))
	payload := &api.PushPayload{Ref: "refs/heads/master", Commits: []*api.PayloadCommit{{}}}
	count := func() int64 {
		n, err := db.GetEngine(t.Context()).Count(&webhook_model.HookTask{HookID: hook.ID})
		require.NoError(t, err)
		return n
	}

	// allowed: one task, which redelivery can replay
	require.NoError(t, PrepareTestWebhook(t.Context(), hook, webhook_module.HookEventPush, payload))
	require.EqualValues(t, 1, count())
	task := unittest.AssertExistsAndLoadBean(t, &webhook_model.HookTask{HookID: hook.ID})

	// blocked: neither the test delivery nor the redelivery enqueues a task
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyWebhookAllowedTypes, Value: "slack"}})
	require.NoError(t, PrepareTestWebhook(t.Context(), hook, webhook_module.HookEventPush, payload))
	require.NoError(t, ReplayHookTask(t.Context(), hook, task.UUID))
	assert.EqualValues(t, 1, count())
}
