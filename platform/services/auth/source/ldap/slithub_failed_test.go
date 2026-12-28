// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ldap

import (
	"crypto/tls"
	"net"
	"net/http/httptest"
	"testing"

	"gitea.dev/modules/log"
	slithub_egress "gitea.dev/modules/slithub/egress"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDialFailureLogged(t *testing.T) {
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: slithub_egress.DestLDAP.Key(), Value: true}})
	t.Cleanup(func() { registry.Replace(nil) })
	web := httptest.NewUnstartedServer(nil) // only its built-in test certificate is used
	web.StartTLS()
	defer web.Close()
	lines, cancel := test.NewLogLines(log.DEFAULT)
	defer cancel()

	for _, protocol := range []SecurityProtocol{SecurityProtocolLDAPS, SecurityProtocolStartTLS, SecurityProtocolUnencrypted} {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		port := l.Addr().(*net.TCPAddr).Port
		reason := "unknown authority"
		if protocol == SecurityProtocolUnencrypted {
			require.NoError(t, l.Close())
			reason = "connect"
		} else {
			go serveOne(l, &tls.Config{Certificates: web.TLS.Certificates}, protocol == SecurityProtocolStartTLS)
		}
		lines.Take("")
		_, err = dial(&Source{Host: "127.0.0.1", Port: port, SecurityProtocol: protocol, Timeout: 5})
		require.Error(t, err)
		got := lines.Take("dest=ldap host=127.0.0.1 outcome=failed")
		require.Len(t, got, 1, protocol)
		assert.Contains(t, got[0], reason)
		_ = l.Close()
	}
}
