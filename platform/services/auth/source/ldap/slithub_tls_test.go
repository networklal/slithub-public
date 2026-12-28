// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ldap // slithub: BR-IAM-02-006

import (
	"crypto/tls"
	"errors"
	"net"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	slithub_egress "gitea.dev/modules/slithub/egress"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"
	"gitea.dev/services/slithub/ldapdn"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// startTLSOK is the LDAP answer "success" to the StartTLS request with message ID 1.
var startTLSOK = []byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00}

// serveOne accepts one connection on l, reads one StartTLS request when startTLS is set, and runs the TLS server side.
func serveOne(l net.Listener, cfg *tls.Config, startTLS bool) {
	c, err := l.Accept()
	if err != nil {
		return
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if startTLS {
		if _, err := c.Read(make([]byte, 512)); err != nil {
			return
		}
		if _, err := c.Write(startTLSOK); err != nil {
			return
		}
	}
	s := tls.Server(c, cfg)
	if s.Handshake() == nil {
		_, _ = s.Read(make([]byte, 1)) // until the client closes
	}
}

// TestDialUsesSlithubTLSConfig: the very object slithubTLSConfig returns reaches LDAPS and StartTLS (P16), and its
// error ends the dial.
func TestDialUsesSlithubTLSConfig(t *testing.T) {
	// dial checks egress first: switch DestLDAP on (A-88)
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: slithub_egress.DestLDAP.Key(), Value: true}})
	t.Cleanup(func() { registry.Replace(nil) })

	web := httptest.NewUnstartedServer(nil) // only its built-in test certificate is used
	web.StartTLS()
	defer web.Close()
	server := &tls.Config{Certificates: web.TLS.Certificates}

	for name, protocol := range map[string]SecurityProtocol{"LDAPS": SecurityProtocolLDAPS, "StartTLS": SecurityProtocolStartTLS} {
		t.Run(name, func(t *testing.T) {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			defer l.Close()
			go serveOne(l, server, protocol == SecurityProtocolStartTLS)

			var used atomic.Bool
			src := &Source{Host: "127.0.0.1", Port: l.Addr().(*net.TCPAddr).Port, SecurityProtocol: protocol, Timeout: 10}
			var asked *Source
			defer test.MockVariableValue(&slithubTLSConfig, func(s *Source) (*tls.Config, error) {
				asked = s
				return &tls.Config{InsecureSkipVerify: true, VerifyConnection: func(tls.ConnectionState) error { used.Store(true); return nil }}, nil
			})()
			conn, err := dial(src)
			require.NoError(t, err)
			defer conn.Close()
			assert.Same(t, src, asked)
			assert.True(t, used.Load(), "the returned config runs the handshake")

			broken := errors.New("recorder error")
			defer test.MockVariableValue(&slithubTLSConfig, func(*Source) (*tls.Config, error) { return nil, broken })()
			conn, err = dial(src)
			assert.Nil(t, conn)
			require.ErrorIs(t, err, broken)
			assert.ErrorContains(t, err, "error in TLS settings")
			assert.NotErrorIs(t, err, slithub_egress.ErrEgressOff)
		})
	}
}

// TestTLSOptionsInCfgJSON: the six fields survive the stored JSON, and a row saved before S45b reads as empty.
func TestTLSOptionsInCfgJSON(t *testing.T) {
	src := &Source{
		Name: "corp", SlithubTLSCAFile: "/tls/ca.pem", SlithubTLSMinVersion: "1.2", SlithubTLSMaxVersion: "1.3",
		SlithubTLSCiphers: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", SlithubTLSCertFile: "/tls/client.pem", SlithubTLSKeyFile: "/tls/client.key",
	}
	want := ldapdn.TLSOptions{
		CAFile: "/tls/ca.pem", MinVersion: "1.2", MaxVersion: "1.3", Ciphers: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
		CertFile: "/tls/client.pem", KeyFile: "/tls/client.key",
	}
	assert.Equal(t, want, src.SlithubTLSOptions())
	bs, err := src.ToDB()
	require.NoError(t, err)
	back := &Source{}
	require.NoError(t, back.FromDB(bs))
	assert.Equal(t, want, back.SlithubTLSOptions())

	old := &Source{}
	require.NoError(t, old.FromDB([]byte(`{"Name":"corp","SkipVerify":true}`)))
	assert.Equal(t, ldapdn.TLSOptions{}, old.SlithubTLSOptions())
}
