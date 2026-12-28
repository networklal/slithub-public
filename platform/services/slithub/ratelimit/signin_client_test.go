// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ratelimit

import (
	"net/http"
	"net/http/httptest"
	"testing"

	slithub_netaddr "gitea.dev/modules/slithub/netaddr"

	"github.com/chi-middleware/proxy"
	"github.com/stretchr/testify/assert"
)

// TestSignInBucketPerClientBehindProxy: two clients behind the tunnel, each with its own X-Forwarded-For from a trusted
// proxy, get separate sign-in buckets; the chain is the one routers/common.ForwardedHeadersHandler builds (contract X8b
// 4.17 part K; the remote-address case is TestSignInBucketPerClient).
func TestSignInBucketPerClientBehindProxy(t *testing.T) {
	setup(t, SurfaceSignIn, 1, 3)
	opt := proxy.NewForwardedHeadersOptions().WithForwardLimit(1).ClearTrustedProxies()
	opt.AddTrustedProxy("127.0.0.1")
	h := slithub_netaddr.WithoutRealIP(proxy.ForwardedHeaders(opt))(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if CheckSignIn(r.RemoteAddr, "u") != nil {
			w.WriteHeader(http.StatusTooManyRequests)
		}
	}))
	signIn := func(client string) int {
		req := httptest.NewRequest(http.MethodPost, "/user/login", nil)
		req.RemoteAddr = "127.0.0.1:40000"
		req.Header.Set("X-Forwarded-For", client)
		resp := httptest.NewRecorder()
		h.ServeHTTP(resp, req)
		return resp.Code
	}
	for range 3 {
		assert.Equal(t, http.StatusOK, signIn("198.51.100.20"))
	}
	assert.Equal(t, http.StatusTooManyRequests, signIn("198.51.100.20"))
	assert.Equal(t, http.StatusOK, signIn("198.51.100.21"))
}
