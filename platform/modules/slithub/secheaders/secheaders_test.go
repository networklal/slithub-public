// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package secheaders

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"

	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func init() {
	setting.AppURL = "https://git.example.org/"
	setting.ReverseProxyLimit = 1
	setting.ReverseProxyTrustedProxies = []string{"127.0.0.0/8", "::1/128"}
}

func set(t *testing.T, kv map[string]any) {
	var vs []registry.Value
	for k, v := range kv {
		vs = append(vs, registry.Value{ScopeKind: registry.ScopeInstance, Key: k, Value: v})
	}
	registry.Replace(vs)
	t.Cleanup(func() { registry.Replace(nil) })
}

func serve(peer string, hdr map[string]string, target string, withTLS bool) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, target, nil)
	req.RemoteAddr = peer
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	if withTLS {
		req.TLS = &tls.ConnectionState{}
	}
	rec := httptest.NewRecorder()
	Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })).ServeHTTP(rec, req)
	return rec
}

func TestReferrerPolicyAlways(t *testing.T) {
	set(t, nil)
	rec := serve("203.0.113.5:1234", nil, "/", false)
	assert.Equal(t, "strict-origin-when-cross-origin", rec.Header().Get("Referrer-Policy"))
	assert.Empty(t, rec.Header().Get("Strict-Transport-Security"))
	set(t, map[string]any{registry.KeySecurityReferrerPolicy: "no-referrer"})
	assert.Equal(t, "no-referrer", serve("203.0.113.5:1234", nil, "/", false).Header().Get("Referrer-Policy"))
}

func TestHSTSTrustedHTTPS(t *testing.T) {
	https := map[string]string{"X-Forwarded-Proto": "https"}
	set(t, nil)
	rec := serve("127.0.0.1:5000", https, "/", false)
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "max-age=31536000", rec.Header().Get("Strict-Transport-Security"))
	set(t, map[string]any{registry.KeyHstsIncludeSubdomains: true})
	assert.Equal(t, "max-age=31536000; includeSubDomains", serve("127.0.0.1:5000", https, "/", false).Header().Get("Strict-Transport-Security"))
	set(t, map[string]any{registry.KeyHstsMaxAgeSeconds: int64(0)})
	assert.Equal(t, "max-age=0", serve("[::1]:5000", https, "/", false).Header().Get("Strict-Transport-Security"))
}

func TestForwardedHeaderUntrusted(t *testing.T) {
	set(t, nil)
	for _, proto := range []string{"https", "http"} {
		rec := serve("203.0.113.5:1234", map[string]string{"X-Forwarded-Proto": proto}, "/", false)
		assert.Equal(t, http.StatusOK, rec.Code, proto)
		assert.Empty(t, rec.Header().Get("Strict-Transport-Security"), proto)
		assert.Empty(t, rec.Header().Get("Location"), proto)
	}
}

func TestRedirectTrustedHTTP(t *testing.T) {
	set(t, nil)
	hdr := map[string]string{"X-Forwarded-Proto": "http", "X-Forwarded-Host": "evil.example", "Host": "evil.example"}
	rec := serve("127.0.0.1:5000", hdr, "http://evil.example/a/b?x=1", false)
	assert.Equal(t, http.StatusPermanentRedirect, rec.Code)
	assert.Equal(t, "https://git.example.org/a/b?x=1", rec.Header().Get("Location"))
	assert.Empty(t, rec.Header().Get("Strict-Transport-Security"))
	set(t, map[string]any{registry.KeySecurityTLSRedirect: false})
	assert.Equal(t, http.StatusOK, serve("127.0.0.1:5000", hdr, "/", false).Code)
}

func TestTLSRequest(t *testing.T) {
	set(t, nil)
	assert.Equal(t, "max-age=31536000", serve("203.0.113.5:1234", nil, "/", true).Header().Get("Strict-Transport-Security"))
}

// TestTLSRedirectStaysOnContentHost (contract S50 D21): a plain-HTTP request of the content host is redirected to the
// configured content host, never to the main host and never to the request Host.
func TestTLSRedirectStaysOnContentHost(t *testing.T) {
	cfg, err := setting.NewConfigProviderFromData("[server]\nSLITHUB_CONTENT_HOST = content.git.example.org\n")
	require.NoError(t, err)
	t.Cleanup(test.MockVariableValue(&setting.CfgProvider, cfg))
	t.Cleanup(test.MockVariableValue(&setting.AppDomain, "git.example.org"))
	set(t, map[string]any{registry.KeySecuritySubdomainIsolation: true, registry.KeySecurityTLSRedirect: true})
	plain := map[string]string{"X-Forwarded-Proto": "http"}

	rec := serve("127.0.0.1:5000", plain, "http://CONTENT.git.example.org:999/o/r/raw/branch/main/a?keep=1", false)
	assert.Equal(t, http.StatusPermanentRedirect, rec.Code)
	assert.Equal(t, "https://content.git.example.org/o/r/raw/branch/main/a?keep=1", rec.Header().Get("Location"))
	rec = serve("127.0.0.1:5000", plain, "http://other.example/a", false)
	assert.Equal(t, "https://git.example.org/a", rec.Header().Get("Location"), "the main host keeps its target")
}

// TestTLSRedirectStaysOnRegistryHost (contract S50b 4.2): a plain-HTTP request of the registry host is redirected to
// the registry host, not to the main host.
func TestTLSRedirectStaysOnRegistryHost(t *testing.T) {
	t.Cleanup(test.MockVariableValue(&setting.AppDomain, "git.example.org"))
	set(t, map[string]any{registry.KeySecuritySubdomainIsolation: true, registry.KeySecurityTLSRedirect: true})

	rec := serve("127.0.0.1:5000", map[string]string{"X-Forwarded-Proto": "http"}, "http://REGISTRY.git.example.org:999/v2/?a=1", false)
	assert.Equal(t, http.StatusPermanentRedirect, rec.Code)
	assert.Equal(t, "https://registry.git.example.org/v2/?a=1", rec.Header().Get("Location"))
}
