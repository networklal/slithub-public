// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package isolation

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/modules/web"

	"github.com/stretchr/testify/assert"
)

const registryHost = "registry.example.test"

// callHost sends one request through the host rule for host.
func callHost(method, host, target string, header http.Header, next http.HandlerFunc) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "http://"+host+target, nil)
	for k, v := range header {
		req.Header[k] = v
	}
	if next == nil {
		next = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) }
	}
	resp := httptest.NewRecorder()
	TakeSignature(HostRule(next)).ServeHTTP(resp, req)
	return resp
}

func TestRegistryHostServesRegistriesOnly(t *testing.T) {
	configure(t)
	for _, p := range []string{"/v2/", "/v2/token", "/api/packages/o/generic/p/1/f"} {
		resp := callHost(http.MethodGet, registryHost, p, nil, nil)
		assert.Equal(t, http.StatusTeapot, resp.Code, p)
		assert.Equal(t, "no-referrer", resp.Header().Get("Referrer-Policy"), p)
	}
	for _, p := range []string{"/", "/user/login", "/api/v1/version", "/-/admin", "/o/r/raw/branch/main/a", "/v2x", "/%76%32/{"} {
		assert.Equal(t, http.StatusNotFound, callHost(http.MethodGet, registryHost, p, nil, nil).Code, p)
	}
	silent := callHost(http.MethodGet, registryHost, "/v2/", nil, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Set-Cookie", "a=b")
	})
	assert.Empty(t, silent.Header().Get("Set-Cookie"), "a handler that writes nothing")
	assert.NotEmpty(t, silent.Header().Get("Content-Security-Policy"))
}

func TestRegistryHostDropsCookieKeepsAuthorization(t *testing.T) {
	configure(t)
	t.Cleanup(test.MockVariableValue(&setting.ReverseProxyAuthUser, "X-WEBAUTH-USER"))
	t.Cleanup(test.MockVariableValue(&setting.ReverseProxyAuthEmail, "X-WEBAUTH-EMAIL"))
	t.Cleanup(test.MockVariableValue(&setting.ReverseProxyAuthFullName, "X-WEBAUTH-FULLNAME"))
	drop := []string{"Cookie", "X-Gitea-Fetch-Action", "X-WEBAUTH-USER", "X-WEBAUTH-EMAIL", "X-WEBAUTH-FULLNAME"}
	keep := []string{"Authorization", "PRIVATE-TOKEN", "X-NuGet-ApiKey"}
	for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		header := http.Header{}
		for _, name := range append(drop, keep...) {
			header.Set(name, "x")
		}
		reached := false
		callHost(method, registryHost, "/api/packages/o/nuget/", header, func(_ http.ResponseWriter, req *http.Request) {
			reached = true
			for _, name := range drop {
				assert.Empty(t, req.Header.Get(name), "%s %s", method, name)
			}
			for _, name := range keep {
				assert.Equal(t, "x", req.Header.Get(name), "%s %s", method, name)
			}
		})
		assert.True(t, reached, method)
	}
}

func TestRegistryHostSandboxKeepsAttachment(t *testing.T) {
	configure(t)
	resp := callHost(http.MethodGet, registryHost, "/api/packages/o/generic/p/1/x.html", nil, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Disposition", "attachment; filename=x.html")
		w.Header().Set("WWW-Authenticate", "Basic")
		w.Header().Set("Location", "/elsewhere")
		w.Header().Set("Set-Cookie", "a=b")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("body"))
	})
	assert.Equal(t, http.StatusUnauthorized, resp.Code)
	assert.Equal(t, "body", resp.Body.String())
	assert.Equal(t, "attachment; filename=x.html", resp.Header().Get("Content-Disposition"))
	assert.Equal(t, "Basic", resp.Header().Get("WWW-Authenticate"))
	assert.Equal(t, "/elsewhere", resp.Header().Get("Location"))
	assert.Empty(t, resp.Header().Get("Set-Cookie"))
	csp := resp.Header().Get("Content-Security-Policy")
	assert.Contains(t, csp, "sandbox")
	assert.NotContains(t, csp, "allow-same-origin")
}

// routed sends a request through the real router, which normalises the path before the host rule.
func routed(target string) *httptest.ResponseRecorder {
	r := web.NewRouter()
	r.BeforeRouting(HostRule)
	r.Any("/*", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })
	resp := httptest.NewRecorder()
	r.ServeHTTP(resp, httptest.NewRequest(http.MethodGet, target, nil))
	return resp
}

func TestOtherHostsRefuseRegistryPaths(t *testing.T) {
	configure(t)
	const want = `{"errors":[{"code":"UNSUPPORTED","message":"rule subdomain_isolation: package and container registries are served from https://registry.example.test/"}],` +
		`"message":"rule subdomain_isolation: package and container registries are served from https://registry.example.test/","url":"https://registry.example.test/"}`
	for _, target := range []string{
		"http://example.test/v2/", "http://127.0.0.1/api/packages/o/npm/p", "http://example.test//api//packages///o/npm/p",
	} {
		resp := routed(target)
		assert.Equal(t, http.StatusNotFound, resp.Code, target)
		assert.JSONEq(t, want, resp.Body.String(), target)
		assert.Equal(t, "application/json", resp.Header().Get("Content-Type"), target)
		assert.Equal(t, "nosniff", resp.Header().Get("X-Content-Type-Options"), target)
		assert.Equal(t, "no-store", resp.Header().Get("Cache-Control"), target)
	}
	assert.Equal(t, http.StatusTeapot, routed("http://example.test/o/r").Code)

	t.Run("sub-path", func(t *testing.T) {
		t.Cleanup(test.MockVariableValue(&setting.UseSubURLPath, true))
		t.Cleanup(test.MockVariableValue(&setting.AppSubURL, "/sub"))
		assert.Equal(t, http.StatusNotFound, routed("http://example.test/sub/api/packages/o/npm/p").Code)
		assert.Equal(t, http.StatusNotFound, routed("http://example.test/v2/").Code)
	})

	registry.Replace(nil) // the switch is off
	for _, target := range []string{"http://example.test/v2/", "http://example.test/api/packages/o/npm/p"} {
		assert.Equal(t, http.StatusTeapot, routed(target).Code, target)
	}
}

func TestContentHostKeepsNotFoundOnRegistryPaths(t *testing.T) {
	configure(t)
	for _, p := range []string{"/v2/", "/api/packages/o/npm/p"} {
		resp := call(http.MethodGet, p, nil, nil)
		assert.Equal(t, http.StatusNotFound, resp.Code, p)
		assert.Equal(t, "Not Found\n", resp.Body.String(), p)
	}
}
