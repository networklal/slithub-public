// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package egress

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/test"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// tlsServer is one httptest TLS server per case; its certificate is a CA (testcert), so its PEM is a valid bundle.
func tlsServer(t *testing.T) (*httptest.Server, string) {
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
}

func unrelatedCA(t *testing.T) string {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "unrelated CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func stubReceivers(t *testing.T, addrs ...string) *int {
	calls := new(int)
	t.Cleanup(test.MockVariableValue(&tlsReceivers, func() []TLSReceiver {
		*calls++
		out := make([]TLSReceiver, 0, len(addrs))
		for i, a := range addrs {
			out = append(out, TLSReceiver{Name: []string{"rcv1", "rcv2"}[i], Addr: a})
		}
		return out
	}))
	return calls
}

func TestCABundleRejectsInvalidPEM(t *testing.T) {
	defer setLogForward(false)
	setLogForward(true)
	srv, _ := tlsServer(t)
	stubReceivers(t, srv.Listener.Addr().String())
	err := VerifyCABundle(t.Context(), "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "rule ca_bundle: block 1 is not a CA certificate")
	err = VerifyCABundle(t.Context(), "not pem at all")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "rule ca_bundle:")
}

func TestCABundleRejectsWrongChain(t *testing.T) {
	defer setLogForward(false)
	setLogForward(true)
	srv, _ := tlsServer(t)
	stubReceivers(t, srv.Listener.Addr().String())
	err := VerifyCABundle(t.Context(), unrelatedCA(t))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "rule ca_bundle: receiver rcv1 (127.0.0.1): ")
	assert.Contains(t, err.Error(), "; peer subject ")
	assert.NotContains(t, err.Error(), srv.Listener.Addr().String(), "the port of the receiver stays out of the message")
}

func TestCABundleAcceptsChain(t *testing.T) {
	defer setLogForward(false)
	setLogForward(true)
	a, ca := tlsServer(t)
	b, _ := tlsServer(t) // httptest servers share the test certificate
	stubReceivers(t, a.Listener.Addr().String(), b.Listener.Addr().String())
	require.NoError(t, VerifyCABundle(t.Context(), ca))
}

func TestCABundleSaveDialTimeout(t *testing.T) {
	defer setLogForward(false)
	setLogForward(true)
	ln, err := net.Listen("tcp", "127.0.0.1:0") // accepts and never handshakes
	require.NoError(t, err)
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { c.Close() })
		}
	}()
	_, ca := tlsServer(t)
	stubReceivers(t, ln.Addr().String())
	start := time.Now()
	err = VerifyCABundle(t.Context(), ca)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "receiver rcv1 (127.0.0.1)")
	assert.Less(t, time.Since(start), tlsDialTimeout+2*time.Second)
}

func TestCABundleNotCheckedWhenForwardingOff(t *testing.T) {
	setLogForward(false)
	calls := stubReceivers(t, "127.0.0.1:1")
	require.NoError(t, VerifyCABundle(t.Context(), unrelatedCA(t)))
	assert.Zero(t, *calls, "no receiver is listed or dialled while egress.logforward_enabled is off")
}

func TestTLSDialNeedsBundleAndSwitch(t *testing.T) {
	defer setLogForward(false)
	setLogForward(false)
	_, err := TLSDial("127.0.0.1:1")
	require.ErrorIs(t, err, ErrEgressOff)
	setLogForward(true)
	_, err = TLSDial("127.0.0.1:1")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no CA bundle (logforward.ca_bundle)")
}

// A switch-off during one handshake stops the next dial and refuses the save (SEC-S48a).
func TestCABundleSwitchOffBetweenReceivers(t *testing.T) {
	defer setLogForward(false)
	setLogForward(true)
	first, ca := tlsServer(t)
	first.TLS.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		setLogForward(false)
		return nil, nil
	}
	second, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { second.Close() })
	stubReceivers(t, first.Listener.Addr().String(), second.Addr().String())

	err = VerifyCABundle(t.Context(), ca)
	require.EqualError(t, err, "rule ca_bundle: receiver rcv2 (127.0.0.1): not checked, the egress check refused the dial")
	require.NoError(t, second.(*net.TCPListener).SetDeadline(time.Now().Add(100*time.Millisecond)))
	_, err = second.Accept()
	assert.Error(t, err, "the second receiver was not dialled")
}

func TestCABundleErrorsAreFixed(t *testing.T) {
	defer setLogForward(false)
	setLogForward(true)
	_, ca := tlsServer(t)
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := closed.Addr().String()
	require.NoError(t, closed.Close())
	for addr, want := range map[string]string{
		"s48marker-without-port": "receiver rcv1 (invalid address): the address is not host:port",
		port:                     "receiver rcv1 (127.0.0.1): connection refused",
		"s48.invalid:6514":       "receiver rcv1 (s48.invalid): the host name does not resolve",
	} {
		stubReceivers(t, addr)
		require.EqualError(t, VerifyCABundle(t.Context(), ca), "rule ca_bundle: "+want)
	}
}

func TestCABundleReport(t *testing.T) {
	defer setLogForward(false)
	a, ca := tlsServer(t)
	b, _ := tlsServer(t)
	check := func(on bool, addrs ...string) registry.CABundleReport {
		setLogForward(on)
		stubReceivers(t, addrs...)
		ctx, report := registry.WithCABundleReport(t.Context())
		require.NoError(t, VerifyCABundle(ctx, ca))
		return *report
	}
	assert.Equal(t, registry.CABundleReport{Off: true}, check(false, a.Listener.Addr().String()))
	assert.Equal(t, registry.CABundleReport{}, check(true))
	assert.Equal(t, registry.CABundleReport{Checked: 2}, check(true, a.Listener.Addr().String(), b.Listener.Addr().String()))
}
