// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package private

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/internaltoken"
	"gitea.dev/modules/test"
	"gitea.dev/modules/util"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestInternalAPITLSConfig(t *testing.T) {
	cases := []struct {
		name     string
		protocol setting.Scheme
		localURL string
		local    bool
	}{
		// HTTPUnix always dials the unix socket (a local target), whatever LOCAL_ROOT_URL says
		{"unix socket", setting.HTTPUnix, "https://gitea.example.com/", true},
		{"localhost", setting.HTTP, "http://localhost:3000/", true},
		{"loopback ipv4", setting.HTTPS, "https://127.0.0.1:3000/", true},
		{"loopback ipv6", setting.HTTPS, "https://[::1]:3000/", true},
		{"unspecified ipv4", setting.HTTPS, "https://0.0.0.0:3000/", true},
		{"unspecified ipv6", setting.HTTPS, "https://[::]:3000/", true},
		// any other LOCAL_ROOT_URL is a real network hop and must be verified
		{"remote host", setting.HTTPS, "https://gitea.internal:443/", false},
		{"remote ip", setting.HTTPS, "https://10.0.0.5:3000/", false},
		// an unparseable LOCAL_ROOT_URL is a hard misconfiguration; fail closed to verification
		{"invalid url", setting.HTTPS, "://bad", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			config := internalAPITLSConfig(c.protocol, c.localURL, "gitea.example.com")
			assert.Equal(t, c.local, config.InsecureSkipVerify)
			assert.Equal(t, util.Iif(c.local, "gitea.example.com", ""), config.ServerName)
		})
	}
}

func TestNewInternalRequestSigned(t *testing.T) {
	const secret = "test-internal-secret-value"
	defer test.MockVariableValue(&setting.InternalToken, secret)()
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("X-Gitea-Internal-Auth")
	}))
	defer srv.Close()
	defer test.MockVariableValue(&setting.LocalURL, srv.URL+"/")()

	resp, err := NewInternalRequest(t.Context(), srv.URL+"/x", http.MethodGet).Response()
	require.NoError(t, err)
	_ = resp.Body.Close()

	tok, ok := strings.CutPrefix(got, "Bearer ")
	require.True(t, ok)
	assert.NotEqual(t, secret, tok)
	assert.NoError(t, internaltoken.Verify(tok, time.Now()))
}
