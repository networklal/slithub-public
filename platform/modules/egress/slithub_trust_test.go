// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package egress

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	stdlog "log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"gitea.dev/modules/egress/policy"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	slithub_egress "gitea.dev/modules/slithub/egress"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// useBundle switches the webhook and migration paths on and sets egress.ca_bundle.
func useBundle(bundle []byte) {
	vs := []registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyEgressCABundle, Value: string(bundle)}}
	for _, d := range []slithub_egress.Destination{slithub_egress.DestWebhook, slithub_egress.DestMigration} {
		vs = append(vs, registry.Value{ScopeKind: registry.ScopeInstance, Key: d.Key(), Value: true})
	}
	registry.Replace(vs)
}

func mockOutbound(t *testing.T) {
	t.Cleanup(test.MockVariableValue(&setting.Webhook.AllowedHostList, "loopback"))
	t.Cleanup(test.MockVariableValue(&setting.Webhook.ProxyURLFixed, nil))
	t.Cleanup(test.MockVariableValue(&setting.Migrations.AllowedHostList, "loopback"))
	t.Cleanup(func() { registry.Replace(nil) })
}

func privateCA(t *testing.T, name string) (*test.TestCert, *httptest.Server) {
	ca := test.NewTestCert(t, "private-ca", test.CertOptions{CA: true, Names: []string{name}})
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{ca.TLS()}}
	srv.Config.ErrorLog = stdlog.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return ca, srv
}

func get(c *http.Client, target string) error {
	resp, err := c.Get(target)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

func TestTrustedCA(t *testing.T) {
	mockOutbound(t)
	ca, srv := privateCA(t, "127.0.0.1")
	for name, p := range map[string]*policy.Policy{"webhook": NewWebhookPolicy(), "migration": NewMigrationPolicy(slithub_egress.DestMigration)} {
		useBundle(nil)
		transport := p.NewHTTPTransport()
		client := &http.Client{Transport: transport}
		var unknown x509.UnknownAuthorityError
		assert.ErrorAs(t, get(client, srv.URL), &unknown, name)
		useBundle(ca.PEM)
		require.NoError(t, get(client, srv.URL), name)
		useBundle(nil)
		transport.CloseIdleConnections()
		assert.ErrorAs(t, get(client, srv.URL), &unknown, name)
	}
}

func TestTrustedCABehindProxy(t *testing.T) {
	mockOutbound(t)
	ca, srv := privateCA(t, "127.0.0.1")
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstream, err := net.Dial("tcp", r.Host)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		client, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			_ = upstream.Close()
			return
		}
		_, _ = client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		go func() { _, _ = io.Copy(upstream, client); _ = upstream.Close() }()
		_, _ = io.Copy(client, upstream)
		_ = client.Close()
	}))
	defer proxy.Close()
	proxyURL, err := url.Parse(proxy.URL)
	require.NoError(t, err)

	useBundle(ca.PEM)
	transport := policy.NewPolicy("test", policy.Lax, policy.WithAllow("loopback", ""), policy.WithSwitch(slithub_egress.DestWebhook),
		policy.WithProxy(http.ProxyURL(proxyURL))).NewHTTPTransport()
	defer transport.CloseIdleConnections()
	require.NoError(t, get(&http.Client{Transport: transport}, srv.URL))
}

func TestFailedConnectionLogged(t *testing.T) {
	mockOutbound(t)
	useBundle(nil)
	lines, cancel := test.NewLogLines(log.DEFAULT)
	defer cancel()
	client := &http.Client{Transport: NewWebhookPolicy().NewHTTPTransport()}
	const prefix = "dest=webhook host=127.0.0.1 outcome=failed reason="
	failed := func(target, reason string) {
		t.Helper()
		lines.Take("")
		require.Error(t, get(client, target+"/secretpath?token=q1w2"))
		got := lines.Take("outcome=failed")
		require.Len(t, got, 1, target)
		assert.Contains(t, got[0], prefix)
		assert.Contains(t, got[0], reason)
		assert.NotContains(t, got[0], "\n")
		assert.NotContains(t, got[0], "secretpath")
		assert.NotContains(t, got[0], "q1w2")
	}

	_, unknown := privateCA(t, "127.0.0.1")
	failed(unknown.URL, "unknown authority")

	wrongCA, wrong := privateCA(t, "other.test")
	useBundle(wrongCA.PEM)
	failed(wrong.URL, "IP SANs") // the certificate names another host

	feedCA, feed := privateCA(t, "a\nforged")
	useBundle(feedCA.PEM)
	lines.Take("")
	require.Error(t, get(client, strings.Replace(feed.URL, "127.0.0.1", "localhost", 1)))
	forged := lines.Take("dest=webhook host=localhost outcome=failed")
	require.NotEmpty(t, forged)
	assert.Contains(t, forged[0], `a\nforged`, "the line feed of the name is quoted")
	assert.NotContains(t, forged[0], "\n")

	plain := httptest.NewServer(http.NotFoundHandler())
	defer plain.Close()
	failed("https://"+plain.Listener.Addr().String(), "first record does not look like a TLS handshake")

	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	closed := "http://" + l.Addr().String()
	require.NoError(t, l.Close())
	failed(closed, "connect")

	t.Cleanup(test.MockVariableValue(&setting.Webhook.AllowedHostList, ""))
	client = &http.Client{Transport: NewWebhookPolicy().NewHTTPTransport()}
	lines.Take("")
	err = get(client, plain.URL)
	assert.True(t, errors.Is(err, policy.ErrDenied), "%v", err)
	got := lines.Take("outcome=")
	require.NotEmpty(t, got)
	for _, line := range got {
		assert.NotContains(t, line, "outcome=failed")
	}
}
