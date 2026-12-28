// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package smtp

import (
	"bufio"
	"crypto/tls"
	"net"
	"net/smtp"
	"strings"
	"testing"

	"gitea.dev/modules/log"
	slithub_egress "gitea.dev/modules/slithub/egress"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// serveSMTP answers one connection: mode "tls" is SMTPS, "starttls" offers STARTTLS, "plain" refuses AUTH.
func serveSMTP(l net.Listener, cfg *tls.Config, mode string) {
	c, err := l.Accept()
	if err != nil {
		return
	}
	defer c.Close()
	if mode == "tls" {
		_ = tls.Server(c, cfg).Handshake()
		return
	}
	_, _ = c.Write([]byte("220 test\r\n"))
	r := bufio.NewReader(c)
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		answer := "535 no\r\n"
		switch {
		case strings.HasPrefix(line, "EHLO") && mode == "starttls":
			answer = "250-test\r\n250 STARTTLS\r\n"
		case strings.HasPrefix(line, "EHLO"):
			answer = "250-test\r\n250 AUTH PLAIN\r\n"
		case strings.HasPrefix(line, "STARTTLS"):
			_, _ = c.Write([]byte("220 go\r\n"))
			_ = tls.Server(c, cfg).Handshake()
			return
		case strings.HasPrefix(line, "QUIT"):
			answer = "221 bye\r\n"
		}
		if _, err := c.Write([]byte(answer)); err != nil {
			return
		}
	}
}

func TestAuthenticateFailureLogged(t *testing.T) {
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: slithub_egress.DestSMTP.Key(), Value: true}})
	t.Cleanup(func() { registry.Replace(nil) })
	cert := test.NewTestCert(t, "smtp", test.CertOptions{Names: []string{"127.0.0.1"}})
	cfg := &tls.Config{Certificates: []tls.Certificate{cert.TLS()}}
	lines, cancel := test.NewLogLines(log.DEFAULT)
	defer cancel()

	for _, c := range []struct {
		mode, reason string
		forceTLS     bool
		failures     int
	}{
		{mode: "tls", reason: "unknown authority", forceTLS: true, failures: 1},
		{mode: "starttls", reason: "unknown authority", failures: 1},
		{mode: "closed", reason: "connect", failures: 1},
		{mode: "plain"},
	} {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		port := l.Addr().(*net.TCPAddr).Port
		if c.mode == "closed" {
			require.NoError(t, l.Close())
		} else {
			go serveSMTP(l, cfg, c.mode)
		}
		lines.Take("")
		require.Error(t, Authenticate(smtp.PlainAuth("", "u", "p", "127.0.0.1"), &Source{Host: "127.0.0.1", Port: port, ForceSMTPS: c.forceTLS}), c.mode)
		got := lines.Take("outcome=failed")
		require.Len(t, got, c.failures, c.mode)
		if c.failures > 0 {
			assert.Contains(t, got[0], "dest=smtp host=127.0.0.1 outcome=failed")
			assert.Contains(t, got[0], c.reason)
		}
		_ = l.Close()
	}
}
