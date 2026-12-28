// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package egress

import (
	"crypto/tls"
	"io"
	stdlog "log"
	"net/http"
	"net/http/httptest"
	"testing"

	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The guard is set once per process and stays on the default transport after this test.
func TestSignInTransportTrusts(t *testing.T) {
	t.Cleanup(func() { registry.Replace(nil) })
	registry.Replace(nil)
	require.NoError(t, GuardDefaultTransport())
	require.NoError(t, GuardDefaultTransport())

	ca := test.NewTestCert(t, "signin-ca", test.CertOptions{CA: true, Names: []string{"127.0.0.1"}})
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{ca.TLS()}}
	srv.EnableHTTP2 = true
	srv.Config.ErrorLog = stdlog.New(io.Discard, "", 0)
	srv.StartTLS()
	defer srv.Close()

	lines, cancel := test.NewLogLines(log.DEFAULT)
	defer cancel()
	for range 2 {
		resp, err := http.DefaultClient.Get(srv.URL)
		if err == nil {
			_ = resp.Body.Close()
		}
		require.Error(t, err)
	}
	assert.Len(t, lines.Take("dest=oauth2 host=127.0.0.1 outcome=failed"), 2)

	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyEgressCABundle, Value: string(ca.PEM)}})
	resp, err := http.DefaultClient.Get(srv.URL)
	require.NoError(t, err)
	require.NoError(t, resp.Body.Close())
	assert.Equal(t, 2, resp.ProtoMajor, "HTTP/2 stays on")
	http.DefaultClient.CloseIdleConnections()
}
