// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	user_model "gitea.dev/models/user"
	"gitea.dev/modules/json"
	api "gitea.dev/modules/structs"
	"gitea.dev/services/contexttest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseDryRun(t *testing.T) {
	for raw, want := range map[string]bool{"": false, "dry_run=true": true, "dry_run=false": false} {
		q, _ := url.ParseQuery(raw)
		got, err := parseDryRun(q)
		require.NoError(t, err, raw)
		assert.Equal(t, want, got, raw)
	}
	for _, raw := range []string{"dry_run=yes", "dry_run=1", "dry_run=", "dry_run=TRUE"} {
		q, _ := url.ParseQuery(raw)
		_, err := parseDryRun(q)
		assert.EqualError(t, err, "dry_run: rule format: must be true or false", raw)
	}
}

func message(t *testing.T, body string) string {
	var e struct {
		Message string `json:"message"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &e))
	return e.Message
}

// TestDecodeStrict needs no database: every refusal is 422 with the D9 form "<field>: rule <rule>: <text>".
func TestDecodeStrict(t *testing.T) {
	for _, c := range []struct{ name, body, want string }{
		{"unknown key", `{"value":1,"extra":2}`, `body: rule format: unknown field "extra"`},
		{"wrong type", `[1]`, "body: rule format: "},
		{"malformed", `{"value":`, "body: rule format: "},
		{"missing value", `{}`, "value: rule type: value is required"},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx, resp := contexttest.MockAPIContext(t, "PUT /api/v1/admin/limits/repo.max_creation")
			ctx.Req.Body = io.NopCloser(strings.NewReader(c.body))
			_, ok := decodeValue(ctx)
			assert.False(t, ok)
			assert.Equal(t, http.StatusUnprocessableEntity, resp.Code)
			assert.True(t, strings.HasPrefix(message(t, resp.Body.String()), c.want), resp.Body.String())
		})
	}

	t.Run("document item unknown key", func(t *testing.T) {
		ctx, resp := contexttest.MockAPIContext(t, "POST /api/v1/admin/limits/apply")
		ctx.Req.Body = io.NopCloser(strings.NewReader(`{"version":1,"settings":[{"key":"a.b","bogus":1}]}`))
		var doc api.SlithubSettingsDocument
		assert.False(t, decodeStrict(ctx, &doc, documentFields, "settings", itemFields))
		assert.Equal(t, http.StatusUnprocessableEntity, resp.Code)
		assert.Equal(t, "body: rule format: unknown field settings[0].bogus", message(t, resp.Body.String()))
	})

	t.Run("version not 1", func(t *testing.T) {
		ctx, resp := contexttest.MockAPIContext(t, "POST /api/v1/admin/limits/apply?dry_run=true")
		ctx.Doer = &user_model.User{ID: 1, IsAdmin: true}
		ctx.Req.Body = io.NopCloser(strings.NewReader(`{"version":2,"settings":[]}`))
		ApplyLimits(ctx)
		assert.Equal(t, http.StatusUnprocessableEntity, resp.Code)
		assert.Equal(t, "version: rule format: version must be 1", message(t, resp.Body.String()))
	})

	// x3 review fix (S3 security item 10): the registry check of a list entry reaches REST as 422 naming the rule.
	t.Run("auth_allowlist not a CIDR list", func(t *testing.T) {
		ctx, resp := contexttest.MockAPIContext(t, "PUT /api/v1/admin/limits/ratelimit.auth_allowlist")
		ctx.SetPathParam("key", "ratelimit.auth_allowlist")
		ctx.Doer = &user_model.User{ID: 1, IsAdmin: true}
		ctx.Req.Body = io.NopCloser(strings.NewReader(`{"value":"10.0.0.0"}`))
		SetInstanceLimit(ctx)
		assert.Equal(t, http.StatusUnprocessableEntity, resp.Code)
		assert.Contains(t, message(t, resp.Body.String()), "rule cidr: ")
	})

	t.Run("dry_run not a boolean", func(t *testing.T) {
		ctx, resp := contexttest.MockAPIContext(t, "POST /api/v1/admin/limits/apply?dry_run=yes")
		ctx.Doer = &user_model.User{ID: 1, IsAdmin: true}
		ctx.Req.Body = io.NopCloser(strings.NewReader(`{"version":1,"settings":[]}`))
		ApplyLimits(ctx)
		assert.Equal(t, http.StatusUnprocessableEntity, resp.Code)
		assert.Equal(t, "dry_run: rule format: must be true or false", message(t, resp.Body.String()))
	})
}
