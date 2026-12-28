// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package log

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestConnWriterTLSUsesBundle: a conn writer with PROTOCOL=tls dials through SlithubTLSDial (contract S48 4.4);
// without the hook, "tls" is no network and the writer fails closed.
func TestConnWriterTLSUsesBundle(t *testing.T) {
	srv := httptest.NewTLSServer(nil) // only for its test certificate (a CA for 127.0.0.1)
	cert := srv.TLS.Certificates[0]
	srv.Close()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	require.NoError(t, err)
	defer ln.Close()
	got := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		line, _ := bufio.NewReader(c).ReadString('\n')
		got <- line
	}()

	w := connWriter{Net: "tls", Addr: ln.Addr().String()}
	defer w.Close()
	_, err = w.Write([]byte("no hook\n"))
	require.Error(t, err, "without SlithubTLSDial a tls writer does not connect")

	pool := x509.NewCertPool()
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	require.NoError(t, err)
	pool.AddCert(leaf)
	old := SlithubTLSDial
	defer func() { SlithubTLSDial = old }()
	SlithubTLSDial = func(addr string) (net.Conn, error) {
		return tls.Dial("tcp", addr, &tls.Config{ServerName: "127.0.0.1", RootCAs: pool, MinVersion: tls.VersionTLS12})
	}
	_, err = w.Write([]byte("over tls\n"))
	require.NoError(t, err)
	assert.Equal(t, "over tls\n", <-got)
}
