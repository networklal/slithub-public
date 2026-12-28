// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestOpsEntries: contract S48 section 3; the ca_bundle Check parses only and never calls CABundleVerify.
func TestOpsEntries(t *testing.T) {
	size, ok := Lookup(KeyInstanceSize)
	require.True(t, ok)
	assert.Equal(t, []string{"trial", "single_node", "large"}, size.Enum)
	assert.Equal(t, "trial", size.Default())
	assert.Equal(t, []ScopeKind{ScopeInstance}, size.Scopes)
	assert.True(t, size.AdminOnly)
	assert.False(t, size.Lockable)
	assert.Equal(t, UnitInstanceSize, size.Unit)
	assert.NotEmpty(t, size.Description)
	_, err := Validate(size, ScopeInstance, "huge")
	require.Error(t, err)

	ca, ok := Lookup(KeyLogforwardCABundle)
	require.True(t, ok)
	assert.Equal(t, "", ca.Default())
	assert.Equal(t, []ScopeKind{ScopeInstance}, ca.Scopes)
	assert.True(t, ca.AdminOnly)
	assert.Equal(t, UnitPEM, ca.Unit)
	assert.NotEmpty(t, ca.Description)

	called := false
	old := CABundleVerify
	CABundleVerify = func(context.Context, string) error { called = true; return nil }
	defer func() { CABundleVerify = old }()
	_, err = Validate(ca, ScopeInstance, "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "value: rule ca_bundle: block 1 is not a CA certificate:")
	_, err = Validate(ca, ScopeInstance, "")
	require.NoError(t, err)
	_, err = Validate(ca, ScopeInstance, string(make([]byte, maxCABundleBytes+1)))
	require.ErrorContains(t, err, "the bundle is larger than 262144 bytes")
	assert.False(t, called, "Validate never dials")
}

// Only certificate blocks and whitespace pass, and a refusal never quotes the input (BR-ADMIN-07-004, SEC-S48a).
func TestParseCABundleConsumesAll(t *testing.T) {
	ca := selfSignedCA(t)
	_, err := ParseCABundle("\n  " + ca + "\n\t" + ca + "  \n")
	require.NoError(t, err)
	body := strings.TrimPrefix(ca, "-----BEGIN CERTIFICATE-----\n")
	for _, c := range []struct{ name, in, want string }{
		{"text before", "s48marker\n" + ca, "block 1 is not a CA certificate: unexpected content"},
		{"text between", ca + "s48marker\n" + ca, "block 2 is not a CA certificate: unexpected content"},
		{"text after", ca + "s48marker", "block 2 is not a CA certificate: unexpected content"},
		{"header", "-----BEGIN CERTIFICATE-----\nNote: s48marker\n\n" + body, "block 1 is not a CA certificate: PEM headers are not allowed"},
		{"broken first block", "-----BEGIN CERTIFICATE-----\ns48marker!\n-----END CERTIFICATE-----\n" + ca, "block 1 is not a CA certificate: unexpected content"},
		{"type with more text", "-----BEGIN CERTIFICATE-----s48marker-----\n" + body, "block 1 is not a CA certificate: unexpected content"},
		{"other type", strings.ReplaceAll(ca, "CERTIFICATE", "s48marker"), "block 1 is not a CA certificate: PEM type is not CERTIFICATE"},
		{"not a certificate", "-----BEGIN CERTIFICATE-----\nczQ4bWFya2Vy\n-----END CERTIFICATE-----\n", "block 1 is not a CA certificate: invalid certificate"},
	} {
		_, err := ParseCABundle(c.in)
		require.EqualError(t, err, c.want, c.name)
	}
}

func selfSignedCA(t *testing.T) string {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// A bundle with any non-CA certificate is refused on parse, save and connect alike (BR-ADMIN-07-004, S48 D11).
func TestParseCABundleRefusesLeafInBundle(t *testing.T) {
	ca := selfSignedCA(t)
	leaf := selfSignedLeaf(t)
	_, err := ParseCABundle(ca + leaf)
	require.EqualError(t, err, "block 2 is not a CA certificate: supply only CA certificates")
	_, err = ParseCABundle(leaf + ca)
	require.EqualError(t, err, "block 1 is not a CA certificate: supply only CA certificates")
	_, err = ParseCABundle(leaf)
	require.EqualError(t, err, "block 1 is not a CA certificate: supply only CA certificates")
	assert.NotContains(t, err.Error(), "BEGIN")

	ca2, err := ParseCABundle(ca + ca)
	require.NoError(t, err)
	assert.Len(t, ca2, 2)

	entry, ok := Lookup(KeyLogforwardCABundle)
	require.True(t, ok)
	_, err = Validate(entry, ScopeInstance, ca+leaf)
	require.EqualError(t, err, "value: rule ca_bundle: block 2 is not a CA certificate: supply only CA certificates")
}

func selfSignedLeaf(t *testing.T) string {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(3), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"logs.example.test"}, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}
