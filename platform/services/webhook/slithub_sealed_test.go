// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package webhook // slithub: 0016

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"gitea.dev/models/db"
	"gitea.dev/models/unittest"
	webhook_model "gitea.dev/models/webhook"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	slithub_egress "gitea.dev/modules/slithub/egress"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	webhook_module "gitea.dev/modules/webhook"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDeliverSealed(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	ctx := t.Context()
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: slithub_egress.DestWebhook.Key(), Value: true}})
	var hits, signed int
	const key = "made-up-signing-value"
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		body, _ := io.ReadAll(r.Body)
		mac := hmac.New(sha256.New, []byte(key))
		mac.Write(body)
		if r.Header.Get("X-Hub-Signature-256") == "sha256="+hex.EncodeToString(mac.Sum(nil)) {
			signed++
		}
	}))
	defer s.Close()

	deliver := func(url, method string) (*webhook_model.Webhook, *webhook_model.HookTask, error) {
		hook := &webhook_model.Webhook{RepoID: 3, URL: url, Secret: key, HTTPMethod: method, ContentType: webhook_model.ContentTypeJSON, IsActive: true, Type: webhook_module.GITEA}
		require.NoError(t, webhook_model.CreateWebhook(ctx, hook))
		task, err := webhook_model.CreateHookTask(ctx, &webhook_model.HookTask{HookID: hook.ID, EventType: webhook_module.HookEventPush, PayloadVersion: 2, PayloadContent: "{}"})
		require.NoError(t, err)
		return hook, task, Deliver(ctx, task)
	}
	stored := func(id int64) string {
		var out string
		for _, col := range []string{"request_content", "response_content"} {
			var v string
			has, err := db.GetEngine(ctx).SQL("SELECT "+col+" FROM hook_task WHERE id = ?", id).Get(&v)
			require.NoError(t, err)
			require.True(t, has)
			out += v
		}
		return out
	}

	_, task, err := deliver(s.URL+"/path-mark", "POST")
	require.NoError(t, err)
	assert.True(t, task.IsSucceed)
	assert.Equal(t, 1, signed)
	assert.NotContains(t, stored(task.ID), "path-mark")

	lc, stop := test.NewLogChecker(log.DEFAULT)
	defer stop()
	lc.Filter("fail-mark").StopMark("sealed-done")
	for _, c := range [][2]string{{"http://127.0.0.1:1/fail-mark", "POST"}, {"http://bad host/fail-mark", "GET"}} {
		_, task, err = deliver(c[0], c[1])
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "fail-mark")
		assert.NotContains(t, stored(task.ID), "fail-mark")
	}
	log.Info("sealed-done")
	filtered, done := lc.Check(5 * time.Second)
	require.True(t, done)
	assert.False(t, filtered[0], "the log holds no address")

	hook, _, err := deliver(s.URL+"/unsigned", "POST")
	require.NoError(t, err)
	before := hits
	defer test.MockVariableValue(&setting.SecretKey, "another-key")()
	// only the secret cannot be read: the address was entered again under the new key
	hook.URL, hook.Secret = s.URL+"/unsigned", ""
	require.NoError(t, webhook_model.UpdateWebhook(ctx, &webhook_model.Webhook{ID: hook.ID, RepoID: 3, URL: hook.URL, URLSealed: "", SecretSealed: hook.SecretSealed, HTTPMethod: "POST", ContentType: webhook_model.ContentTypeJSON, IsActive: true, Type: webhook_module.GITEA, Events: hook.Events}))
	task, err = webhook_model.CreateHookTask(ctx, &webhook_model.HookTask{HookID: hook.ID, EventType: webhook_module.HookEventPush, PayloadVersion: 2, PayloadContent: "{}"})
	require.NoError(t, err)
	require.Error(t, Deliver(ctx, task))
	assert.Equal(t, before, hits, "no request arrives")
	got, err := webhook_model.GetHookTaskByID(ctx, task.ID)
	require.NoError(t, err)
	assert.Contains(t, got.ResponseInfo.Body, "secret of the webhook cannot be read")
}
