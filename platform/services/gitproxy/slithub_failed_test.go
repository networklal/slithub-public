// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package gitproxy

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"gitea.dev/modules/egress/policy"
	"gitea.dev/modules/log"
	slithub_egress "gitea.dev/modules/slithub/egress"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func switchGitOn(t *testing.T, more ...registry.Value) {
	registry.Replace(append(more, registry.Value{ScopeKind: registry.ScopeInstance, Key: slithub_egress.DestGit.Key(), Value: true}))
	t.Cleanup(func() { registry.Replace(nil) })
}

func TestConnectFailureLogged(t *testing.T) {
	switchGitOn(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	closed := l.Addr().String()
	require.NoError(t, l.Close())
	refusing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }))
	defer refusing.Close()
	proxyURL, err := url.Parse(refusing.URL)
	require.NoError(t, err)

	allow := []policy.Option{policy.WithAllow("loopback", ""), policy.WithSwitch(slithub_egress.DestGit)}
	direct := newServer(policy.NewPolicy("test", policy.Lax, allow...), testAuth, nil)
	operator := newServer(policy.NewPolicy("test", policy.Lax, append(allow, policy.WithProxy(http.ProxyURL(proxyURL)))...), testAuth, nil)
	denied := newServer(policy.NewPolicy("test", policy.Lax, policy.WithSwitch(slithub_egress.DestGit)), testAuth, nil)

	lines, cancel := test.NewLogLines(log.DEFAULT)
	defer cancel()
	connect := func(srv *server, target, directValue string) []string {
		lines.Take("")
		req := httptest.NewRequest(http.MethodConnect, target, nil)
		req.Header.Set("Proxy-Authorization", testAuth)
		if directValue != "" {
			req.Header.Set(directHeader, directValue)
		}
		srv.ServeHTTP(httptest.NewRecorder(), req)
		return lines.Take("outcome=")
	}
	count := func(got []string, host string) (n int) {
		for _, line := range got {
			if strings.Contains(line, "dest=git host="+host+" outcome=failed") {
				n++
			}
		}
		return n
	}
	assert.Equal(t, 1, count(connect(direct, closed, ""), "127.0.0.1"))
	assert.Equal(t, 1, count(connect(direct, closed, "1"), "127.0.0.1"))
	assert.Equal(t, 1, count(connect(operator, "git.example.test:443", ""), "git.example.test"))
	got := connect(denied, closed, "")
	require.Len(t, got, 2) // switch_on, policy_denied
	assert.Contains(t, got[1], "outcome=policy_denied")
}

// TestProxyCAStaysOwn: the operator's HTTPS proxy is trusted by proxySSLCAInfo alone while a bundle is set.
func TestProxyCAStaysOwn(t *testing.T) {
	other := test.NewTestCert(t, "other-ca", test.CertOptions{CA: true})
	switchGitOn(t, registry.Value{ScopeKind: registry.ScopeInstance, Key: registry.KeyEgressCABundle, Value: string(other.PEM)})
	operator := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer operator.Close()
	roots := x509.NewCertPool()
	roots.AddCert(operator.Certificate())
	proxyURL, err := url.Parse(operator.URL)
	require.NoError(t, err)
	p := policy.NewPolicy("test", policy.Lax, policy.WithAllow("loopback", ""), policy.WithSwitch(slithub_egress.DestGit), policy.WithProxy(http.ProxyURL(proxyURL)))
	srv := newServer(p, testAuth, &tls.Config{RootCAs: roots})
	req := httptest.NewRequest(http.MethodGet, "http://git.example.test/info/refs", nil)
	req.Header.Set("Proxy-Authorization", testAuth)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}
