// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"testing"
	"time"
)

// TestCert is a certificate made for one test run.
type TestCert struct {
	Cert        *x509.Certificate
	Key         crypto.Signer
	PEM, KeyPEM []byte
}

// TLS is the pair as a server certificate.
func (c *TestCert) TLS() tls.Certificate {
	return tls.Certificate{Certificate: [][]byte{c.Cert.Raw}, PrivateKey: c.Key, Leaf: c.Cert}
}

// CertOptions: without a signer the certificate signs itself.
type CertOptions struct {
	CA, ECDSA, Expired bool
	Signer             *TestCert
	Names              []string // DNS names or IP addresses
}

// NewTestCert makes a certificate with the given common name.
func NewTestCert(t *testing.T, commonName string, o CertOptions) *TestCert {
	t.Helper()
	var key crypto.Signer
	var err error
	if o.ECDSA {
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	} else {
		key, err = rsa.GenerateKey(rand.Reader, 2048)
	}
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: commonName},
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(24 * time.Hour), BasicConstraintsValid: true,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if o.Expired {
		tpl.NotAfter = time.Now().Add(-24 * time.Hour)
	}
	if o.CA {
		tpl.IsCA, tpl.KeyUsage, tpl.ExtKeyUsage = true, x509.KeyUsageCertSign, nil
	}
	for _, name := range o.Names {
		if ip := net.ParseIP(name); ip != nil {
			tpl.IPAddresses = append(tpl.IPAddresses, ip)
		} else {
			tpl.DNSNames = append(tpl.DNSNames, name)
		}
	}
	parent, signer := tpl, key
	if o.Signer != nil {
		parent, signer = o.Signer.Cert, o.Signer.Key
	}
	return SignTestCert(t, tpl, parent, key, signer)
}

// SignTestCert signs tpl for key; key is nil when only the public key in pub is known.
func SignTestCert(t *testing.T, tpl, parent *x509.Certificate, key, signer crypto.Signer) *TestCert {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent, key.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return &TestCert{
		Cert: cert, Key: key,
		PEM:    pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		KeyPEM: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	}
}
