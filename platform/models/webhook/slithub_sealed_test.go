// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package webhook // slithub: 0016

import (
	"context"
	"strings"
	"testing"

	"gitea.dev/models/db"
	"gitea.dev/modules/slithub/sealed"
	webhook_module "gitea.dev/modules/webhook"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func rawColumn(t *testing.T, query string, args ...any) string {
	var v string
	has, err := db.GetEngine(t.Context()).SQL(query, args...).Get(&v)
	require.NoError(t, err)
	require.True(t, has)
	return v
}

// The tests below do not reload the fixtures: TestMain of this package inserts the rows that the upstream tests read.
func TestWebhookSealed(t *testing.T) {
	ctx := t.Context()
	t.Cleanup(func() {
		_, err := db.GetEngine(context.Background()).Where("repo_id = ?", 9001).Delete(new(Webhook))
		assert.NoError(t, err)
	})
	raw := func(id int64, col string) string {
		return rawColumn(t, "SELECT "+col+" AS v FROM webhook WHERE id = ?", id)
	}
	check := func(w *Webhook, url, secretValue, meta string) {
		t.Helper()
		for col, want := range map[string]string{"url": url, "secret": secretValue, "meta": meta} {
			v := raw(w.ID, col)
			assert.True(t, strings.HasPrefix(v, sealed.Prefix), col)
			assert.NotContains(t, v, want, col)
		}
		got, err := GetWebhookByID(ctx, w.ID)
		require.NoError(t, err)
		assert.Equal(t, []string{url, secretValue, meta}, []string{got.URL, got.Secret, got.Meta})
	}
	hook := func(mark string) *Webhook {
		return &Webhook{RepoID: 9001, URL: "http://example.test/url-" + mark, Secret: "sig-" + mark, Meta: "meta-" + mark, Events: `{"push_only":true}`, Type: webhook_module.GITEA}
	}

	one := hook("one")
	require.NoError(t, CreateWebhook(ctx, one))
	check(one, "http://example.test/url-one", "sig-one", "meta-one")
	many := []*Webhook{hook("two"), hook("three")}
	require.NoError(t, CreateWebhooks(ctx, many))
	got := make([]*Webhook, 0, 3)
	require.NoError(t, db.GetEngine(ctx).Where("repo_id = ?", 9001).Asc("id").Find(&got))
	require.Len(t, got, 3)
	for i, mark := range []string{"one", "two", "three"} {
		assert.Equal(t, "http://example.test/url-"+mark, got[i].URL)
		check(got[i], "http://example.test/url-"+mark, "sig-"+mark, "meta-"+mark)
	}

	w := got[1]
	w.URL, w.Secret, w.Meta = "http://example.test/new", "sig-new", "meta-new"
	require.NoError(t, UpdateWebhook(ctx, w))
	check(w, "http://example.test/new", "sig-new", "meta-new")
	before := raw(w.ID, "url")
	require.NoError(t, UpdateWebhookLastStatus(ctx, w))
	assert.Equal(t, before, raw(w.ID, "url"))
	check(w, "http://example.test/new", "sig-new", "meta-new")

	w.Secret = ""
	require.NoError(t, UpdateWebhook(ctx, w))
	assert.Empty(t, raw(w.ID, "secret"))
}

func TestHookTaskSealed(t *testing.T) {
	ctx := t.Context()
	task, err := CreateHookTask(ctx, &HookTask{HookID: 9001, PayloadVersion: 2})
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := db.GetEngine(context.Background()).Where("hook_id = ?", 9001).Delete(new(HookTask))
		assert.NoError(t, err)
	})
	task.RequestInfo = &HookRequest{URL: "http://example.test/url-mark", HTTPMethod: "POST"}
	require.NoError(t, UpdateHookTask(ctx, task))
	assert.Equal(t, "http://example.test/url-mark", task.RequestInfo.URL, "the address in memory stays clear")
	stored := rawColumn(t, "SELECT request_content AS v FROM hook_task WHERE id = ?", task.ID)
	assert.Contains(t, stored, sealed.Prefix)
	assert.NotContains(t, stored, "url-mark")
	got, err := GetHookTaskByID(ctx, task.ID)
	require.NoError(t, err)
	assert.Equal(t, "http://example.test/url-mark", got.RequestInfo.URL)
}
