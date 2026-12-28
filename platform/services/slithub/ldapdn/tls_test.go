// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ldapdn_test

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
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gitea.dev/services/slithub/ldapdn"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// issued is a certificate and key made in the test, in memory and as two files.
type issued struct {
	cert              *x509.Certificate
	key               *ecdsa.PrivateKey
	certFile, keyFile string
}

// issue makes a certificate for name; parent nil makes a CA.
func issue(t *testing.T, dir, name string, parent *issued, notAfter time.Time) *issued {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: notAfter.Add(-48 * time.Hour), NotAfter: notAfter, BasicConstraintsValid: true,
	}
	signer, signKey := tmpl, key
	if parent == nil {
		tmpl.IsCA, tmpl.KeyUsage = true, x509.KeyUsageCertSign
	} else {
		signer, signKey = parent.cert, parent.key
		tmpl.DNSNames = []string{name}
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &key.PublicKey, signKey)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	i := &issued{cert: cert, key: key, certFile: filepath.Join(dir, name+".pem"), keyFile: filepath.Join(dir, name+".key")}
	require.NoError(t, os.WriteFile(i.certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	require.NoError(t, os.WriteFile(i.keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600))
	return i
}

func (i *issued) pair() tls.Certificate {
	return tls.Certificate{Certificate: [][]byte{i.cert.Raw}, PrivateKey: i.key}
}

// handshake runs one connection of client against a listener with server and returns the error of each side.
func handshake(t *testing.T, server, client *tls.Config) (clientErr, serverErr error) {
	t.Helper()
	l, err := tls.Listen("tcp", "127.0.0.1:0", server)
	require.NoError(t, err)
	defer l.Close()
	done := make(chan error, 1)
	go func() {
		c, err := l.Accept()
		if err == nil {
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			err = c.(*tls.Conn).Handshake()
			_ = c.Close()
		}
		done <- err
	}()
	c, clientErr := tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", l.Addr().String(), client)
	if clientErr == nil {
		defer c.Close()
	}
	return clientErr, <-done
}

func tlsConfig(t *testing.T, host string, o ldapdn.TLSOptions) *tls.Config {
	t.Helper()
	cfg, err := ldapdn.TLSConfig(host, false, o)
	require.NoError(t, err)
	return cfg
}

var tomorrow = time.Now().Add(24 * time.Hour)

func TestTLSConfigFromFiles(t *testing.T) {
	dir := t.TempDir()
	ca := issue(t, dir, "ca", nil, tomorrow)
	client := issue(t, dir, "client", ca, tomorrow)
	cfg := tlsConfig(t, "ldap.test", ldapdn.TLSOptions{
		CAFile: ca.certFile, MinVersion: "1.2", MaxVersion: "1.3", CertFile: client.certFile, KeyFile: client.keyFile,
		Ciphers: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
	})
	want := x509.NewCertPool()
	want.AddCert(ca.cert)
	assert.True(t, cfg.RootCAs.Equal(want), "only the CA of the file is trusted, never the system pool")
	assert.Equal(t, "ldap.test", cfg.ServerName)
	assert.False(t, cfg.InsecureSkipVerify)
	assert.Equal(t, uint16(tls.VersionTLS12), cfg.MinVersion)
	assert.Equal(t, uint16(tls.VersionTLS13), cfg.MaxVersion)
	assert.Equal(t, []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}, cfg.CipherSuites)
	require.Len(t, cfg.Certificates, 1)
	assert.Equal(t, client.cert.Raw, cfg.Certificates[0].Certificate[0])

	// a source without TLS settings keeps the behaviour before S45b
	plain, err := ldapdn.TLSConfig("ldap.test", true, ldapdn.TLSOptions{})
	require.NoError(t, err)
	assert.True(t, plain.InsecureSkipVerify)
	assert.Nil(t, plain.RootCAs, "the system pool")
	assert.Zero(t, plain.MinVersion)
	assert.Zero(t, plain.MaxVersion)
	assert.Nil(t, plain.CipherSuites)
	assert.Empty(t, plain.Certificates)

	// the files are read at every call: a replaced CA file applies without a restart
	other := issue(t, t.TempDir(), "ca", nil, tomorrow)
	bs, err := os.ReadFile(other.certFile)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(ca.certFile, bs, 0o600))
	want = x509.NewCertPool()
	want.AddCert(other.cert)
	assert.True(t, tlsConfig(t, "ldap.test", ldapdn.TLSOptions{CAFile: ca.certFile}).RootCAs.Equal(want))
}

func TestTLSConfigRefusesExpired(t *testing.T) {
	dir := t.TempDir()
	ca := issue(t, dir, "ca", nil, tomorrow)
	old := issue(t, dir, "ldap.test", ca, time.Now().Add(-24*time.Hour))
	server := &tls.Config{Certificates: []tls.Certificate{old.pair()}}

	err, _ := handshake(t, server, tlsConfig(t, "ldap.test", ldapdn.TLSOptions{CAFile: ca.certFile}))
	var invalid x509.CertificateInvalidError
	require.ErrorAs(t, err, &invalid)
	assert.Equal(t, x509.Expired, invalid.Reason)

	skip, err := ldapdn.TLSConfig("ldap.test", true, ldapdn.TLSOptions{CAFile: ca.certFile})
	require.NoError(t, err)
	err, _ = handshake(t, server, skip)
	assert.NoError(t, err, "the refusal is the validation")
}

func TestTLSConfigRefusesUnknownCA(t *testing.T) {
	dir := t.TempDir()
	ca := issue(t, dir, "ca", nil, tomorrow)
	foreign := issue(t, dir, "ldap.test", issue(t, dir, "ca2", nil, tomorrow), tomorrow)
	err, _ := handshake(t, &tls.Config{Certificates: []tls.Certificate{foreign.pair()}}, tlsConfig(t, "ldap.test", ldapdn.TLSOptions{CAFile: ca.certFile}))
	var unknown x509.UnknownAuthorityError
	assert.ErrorAs(t, err, &unknown)
}

func TestTLSConfigRefusesWrongHost(t *testing.T) {
	dir := t.TempDir()
	ca := issue(t, dir, "ca", nil, tomorrow)
	server := &tls.Config{Certificates: []tls.Certificate{issue(t, dir, "ldap.test", ca, tomorrow).pair()}}
	err, _ := handshake(t, server, tlsConfig(t, "other.test", ldapdn.TLSOptions{CAFile: ca.certFile}))
	var host x509.HostnameError
	require.ErrorAs(t, err, &host)
	err, _ = handshake(t, server, tlsConfig(t, "ldap.test", ldapdn.TLSOptions{CAFile: ca.certFile}))
	assert.NoError(t, err)
}

func TestTLSConfigPresentsClientCert(t *testing.T) {
	dir := t.TempDir()
	ca := issue(t, dir, "ca", nil, tomorrow)
	client := issue(t, dir, "client", ca, tomorrow)
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	server := &tls.Config{Certificates: []tls.Certificate{issue(t, dir, "ldap.test", ca, tomorrow).pair()}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}

	clientErr, serverErr := handshake(t, server, tlsConfig(t, "ldap.test", ldapdn.TLSOptions{CAFile: ca.certFile, CertFile: client.certFile, KeyFile: client.keyFile}))
	assert.NoError(t, clientErr)
	assert.NoError(t, serverErr)
	// with TLS 1.3 the client side ends before the server judges its certificate, so the server error is the proof
	_, serverErr = handshake(t, server, tlsConfig(t, "ldap.test", ldapdn.TLSOptions{CAFile: ca.certFile}))
	assert.ErrorContains(t, serverErr, "client didn't provide a certificate")
}

func TestCheckTLSOptions(t *testing.T) {
	dir := t.TempDir()
	ca := issue(t, dir, "ca", nil, tomorrow)
	a, b := issue(t, dir, "a", ca, tomorrow), issue(t, dir, "b", ca, tomorrow)
	const marker = "file-content-marker"
	text := filepath.Join(dir, "text")
	require.NoError(t, os.WriteFile(text, []byte(marker), 0o600))
	missing := filepath.Join(dir, "missing")
	huge := filepath.Join(dir, "huge")
	require.NoError(t, os.WriteFile(huge, nil, 0o600))
	require.NoError(t, os.Truncate(huge, 1<<30))
	insecure := tls.InsecureCipherSuites()[0].Name

	const (
		caRule  = "tls_ca_file: rule certificate: the file cannot be read or holds no PEM certificate"
		keyRule = "tls_client_key_file: rule pair: the key does not match the certificate or cannot be read"
		setRule = "tls_client_cert_file: rule pair: set the client certificate and the key together"
	)
	for name, c := range map[string]struct {
		o    ldapdn.TLSOptions
		want string
	}{
		"empty":               {ldapdn.TLSOptions{}, ""},
		"full":                {ldapdn.TLSOptions{CAFile: ca.certFile, MinVersion: "1.2", MaxVersion: "1.2", CertFile: a.certFile, KeyFile: a.keyFile}, ""},
		"suites of #6":        {ldapdn.TLSOptions{Ciphers: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"}, ""},
		"relative CA":         {ldapdn.TLSOptions{CAFile: "ca.pem"}, "tls_ca_file: rule path: the path must be absolute"},
		"relative cert":       {ldapdn.TLSOptions{CertFile: "c.pem", KeyFile: a.keyFile}, "tls_client_cert_file: rule path: the path must be absolute"},
		"relative key":        {ldapdn.TLSOptions{CertFile: a.certFile, KeyFile: "c.key"}, "tls_client_key_file: rule path: the path must be absolute"},
		"missing CA":          {ldapdn.TLSOptions{CAFile: missing}, caRule},
		"CA without PEM":      {ldapdn.TLSOptions{CAFile: text}, caRule},
		"CA is a key":         {ldapdn.TLSOptions{CAFile: a.keyFile}, caRule},
		"CA is a folder":      {ldapdn.TLSOptions{CAFile: dir}, caRule},
		"CA is a device":      {ldapdn.TLSOptions{CAFile: "/dev/zero"}, caRule},
		"CA too large":        {ldapdn.TLSOptions{CAFile: huge}, caRule},
		"minimum version":     {ldapdn.TLSOptions{MinVersion: "1.1"}, "tls_min_version: rule version: allowed are 1.2 and 1.3"},
		"maximum version":     {ldapdn.TLSOptions{MaxVersion: "TLS1.3"}, "tls_max_version: rule version: allowed are 1.2 and 1.3"},
		"order":               {ldapdn.TLSOptions{MinVersion: "1.3", MaxVersion: "1.2"}, "tls_min_version: rule order: the minimum is above the maximum"},
		"unknown suite":       {ldapdn.TLSOptions{Ciphers: "TLS_NO_SUCH_SUITE"}, "tls_ciphers: rule cipher: TLS_NO_SUCH_SUITE is not a TLS 1.2 cipher suite name"},
		"TLS 1.3 suite":       {ldapdn.TLSOptions{Ciphers: "TLS_AES_128_GCM_SHA256"}, "tls_ciphers: rule cipher: TLS_AES_128_GCM_SHA256 is not a TLS 1.2 cipher suite name"},
		"insecure suite":      {ldapdn.TLSOptions{Ciphers: insecure}, "tls_ciphers: rule insecure: " + insecure + " is an insecure cipher suite"},
		"cert without key":    {ldapdn.TLSOptions{CertFile: a.certFile}, setRule},
		"key without cert":    {ldapdn.TLSOptions{KeyFile: a.keyFile}, setRule},
		"key of another cert": {ldapdn.TLSOptions{CertFile: a.certFile, KeyFile: b.keyFile}, keyRule},
		"missing key":         {ldapdn.TLSOptions{CertFile: a.certFile, KeyFile: missing}, keyRule},
		"key without PEM":     {ldapdn.TLSOptions{CertFile: a.certFile, KeyFile: text}, keyRule},
	} {
		t.Run(name, func(t *testing.T) {
			err := ldapdn.CheckTLS(c.o)
			if c.want == "" {
				assert.NoError(t, err)
				return
			}
			require.EqualError(t, err, c.want)
			assert.NotContains(t, err.Error(), marker)
			assert.False(t, strings.Contains(err.Error(), "BEGIN"))
		})
	}
}

// TestCipherListNeedsAName: a blank setting keeps the Go default; a setting without a name is refused at save and at
// dial, and pasted text is not quoted back.
func TestCipherListNeedsAName(t *testing.T) {
	require.NoError(t, ldapdn.CheckTLS(ldapdn.TLSOptions{Ciphers: "  "}))
	for _, list := range []string{",", " , ,"} {
		want := "tls_ciphers: rule cipher: the list holds no cipher suite name"
		assert.EqualError(t, ldapdn.CheckTLS(ldapdn.TLSOptions{Ciphers: list}), want)
		_, err := ldapdn.TLSConfig("ldap.test", false, ldapdn.TLSOptions{Ciphers: list})
		assert.EqualError(t, err, want)
	}
	assert.EqualError(t, ldapdn.CheckTLS(ldapdn.TLSOptions{Ciphers: "fake pasted text"}),
		"tls_ciphers: rule cipher: an entry is not a cipher suite name")
}

// TestPEMFileRead: the bound applies to the bytes read, a mounted symlink works and a directory is refused.
func TestPEMFileRead(t *testing.T) {
	dir := t.TempDir()
	ca := issue(t, dir, "ca", nil, time.Now().Add(time.Hour))
	link := filepath.Join(dir, "link.pem")
	require.NoError(t, os.Symlink(ca.certFile, link))
	require.NoError(t, ldapdn.CheckTLS(ldapdn.TLSOptions{CAFile: link}))

	big := filepath.Join(dir, "big.pem")
	data, err := os.ReadFile(ca.certFile)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(big, append(data, make([]byte, 4<<20)...), 0o600))
	for _, name := range []string{big, dir, "/dev/zero"} {
		assert.Error(t, ldapdn.CheckTLS(ldapdn.TLSOptions{CAFile: name}), name)
	}
}
