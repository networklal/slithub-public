// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package slithub

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"gitea.dev/modules/setting"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
)

func TestOAuthCORS(t *testing.T) {
	defer test.MockVariableValue(&setting.CORSConfig.Enabled, false)()
	called, upstreamUsed := false, false
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { called = true })
	upstream := func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { upstreamUsed = true; h.ServeHTTP(w, r) })
	}
	h := OAuthCORS(upstream)(next)

	r := httptest.NewRequest(http.MethodOptions, "/login/oauth/revoke", nil)
	r.Header.Set("Origin", "http://example.org")
	r.Header.Set("Access-Control-Request-Method", http.MethodPost)
	r.Header.Set("Access-Control-Request-Headers", "authorization,content-type")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	assert.Less(t, w.Code, http.StatusMultipleChoices)
	assert.Equal(t, "*", w.Header().Get("Access-Control-Allow-Origin"))
	assert.False(t, called, "a preflight does not reach the handler")

	r = httptest.NewRequest(http.MethodOptions, "/login/oauth/revoke", nil)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	assert.Equal(t, http.StatusMethodNotAllowed, w.Code)
	assert.False(t, called)

	r = httptest.NewRequest(http.MethodPost, "/login/oauth/revoke", nil)
	r.Header.Set("Origin", "http://example.org")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	assert.True(t, called)
	assert.False(t, upstreamUsed)

	setting.CORSConfig.Enabled = true
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/login/oauth/revoke", nil))
	assert.True(t, upstreamUsed)
}
