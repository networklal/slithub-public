// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub_test

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	audit_model "gitea.dev/models/audit"
	auth_model "gitea.dev/models/auth"
	"gitea.dev/models/db"
	slithub_audit_model "gitea.dev/models/slithub/audit"
	"gitea.dev/models/slithub/tokenscope"
	"gitea.dev/models/unittest"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/reqctx"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/web"
	apiv1 "gitea.dev/routers/api/v1"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// callBasic is call with Basic authentication of user and secret (the password or a token value).
func callBasic(t *testing.T, r *web.Router, user, secret, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	reqCtx, reqDone := context.WithCancel(reqctx.NewRequestContextForTest(t)) // the request ends with ServeHTTP, not with the test
	defer reqDone()
	req = req.WithContext(reqCtx)
	req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(user+":"+secret)))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp := httptest.NewRecorder()
	r.ServeHTTP(resp, req)
	return resp
}

// prepareAuditDB resets the fixtures and the audit chain, so the routes can record events.
func prepareAuditDB(t *testing.T) {
	require.NoError(t, unittest.PrepareTestDatabase())
	t.Cleanup(test.MockVariableValue(&setting.Audit.RecordOutput, setting.AuditRecordOutputDatabase))
	for _, bean := range []any{new(audit_model.Event), new(slithub_audit_model.ChainRow), new(slithub_audit_model.ChainHead), new(slithub_audit_model.Anchor)} {
		_, err := db.GetEngine(t.Context()).Where("1=1").Delete(bean)
		require.NoError(t, err)
	}
	require.NoError(t, db.Insert(t.Context(), &slithub_audit_model.ChainHead{ID: 1}))
	t.Cleanup(func() { registry.Replace(nil) })
}

// TestResourceTokenCreateNeedsBasicAuth: BR-IAM-05-013, F6 D5 (contract X11a section 4.1): a project or group token
// value is handed out only to a caller who proved the password.
func TestResourceTokenCreateNeedsBasicAuth(t *testing.T) {
	prepareAuditDB(t)
	t.Cleanup(test.MockVariableValue(&setting.Service.EnableBasicAuth, true))
	t.Cleanup(test.MockVariableValue(&setting.Service.NoReplyAddress, "noreply.example.org"))
	ctx := t.Context()
	r := apiv1.Routes()
	tok := newToken(t, 2, auth_model.AccessTokenScopeAll)
	body := `{"name":"x11ap","role":"reporter","expires_at":"` + time.Now().Add(30*24*time.Hour).UTC().Format(time.RFC3339) + `"}`
	paths := []string{"/repos/user2/repo1/access_tokens", "/orgs/org3/access_tokens"}

	for _, p := range paths {
		assert.Equal(t, http.StatusUnauthorized, call(t, r, tok, http.MethodPost, p, body).Code, p)
	}
	for _, name := range []string{"x11ap-p1-bot", "x11ap-g3-bot"} {
		_, err := user_model.GetUserByName(ctx, name)
		assert.True(t, user_model.IsErrUserNotExist(err), name)
	}
	targets := []struct {
		kind string
		id   int64
	}{{tokenscope.KindProject, 1}, {tokenscope.KindGroup, 3}}
	for _, target := range targets {
		_, total, err := tokenscope.ListResourceTokens(ctx, target.kind, target.id, db.ListOptions{})
		require.NoError(t, err)
		assert.Zero(t, total, target.kind)
	}

	for _, p := range paths {
		resp := callBasic(t, r, "user2", "password", http.MethodPost, p, body)
		assert.Equal(t, http.StatusCreated, resp.Code, "%s with the password (control): %s", p, resp.Body.String())
	}
}
