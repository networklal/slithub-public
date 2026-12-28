// Copyright 2026 The slithub Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package repository

import (
	"testing"

	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unittest"
	"gitea.dev/models/webhook"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// NFR-014: a copied template webhook whose secret cannot be read must not become one without a secret.
func TestGenerateWebhooksWrongKey(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	defer test.MockVariableValue(&setting.SecretKey, "generate-key-a")()
	const templateID, generatedID = int64(901), int64(902)
	hook := &webhook.Webhook{RepoID: templateID, URL: "https://example.com/hook", Secret: "made-" + "up-mark"}
	require.NoError(t, webhook.CreateWebhook(t.Context(), hook))

	defer test.MockVariableValue(&setting.SecretKey, "generate-key-b")()
	half, err := webhook.GetWebhookByRepoID(t.Context(), templateID, hook.ID)
	require.NoError(t, err)
	half.URL = hook.URL // the address was entered again, the secret was not
	require.NoError(t, webhook.UpdateWebhook(t.Context(), half))

	require.NoError(t, GenerateWebhooks(t.Context(), &repo_model.Repository{ID: templateID}, &repo_model.Repository{ID: generatedID}))
	got := unittest.AssertExistsAndLoadBean(t, &webhook.Webhook{RepoID: generatedID})
	assert.Equal(t, hook.URL, got.URL)
	assert.Empty(t, got.Secret)
	assert.Equal(t, hook.SecretSealed, got.SecretSealed)
}
