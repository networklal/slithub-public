// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package x509sig

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var payload = []byte("tree x\n\nm\n")

type signer struct {
	cert *x509.Certificate
	key  crypto.Signer
}

func newCert(t *testing.T, key crypto.Signer, tmpl, parent *x509.Certificate, parentKey crypto.Signer) *x509.Certificate {
	t.Helper()
	if parent == nil {
		parent, parentKey = tmpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, key.Public(), parentKey)
	require.NoError(t, err)
	c, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return c
}

func ecKey(t *testing.T) crypto.Signer {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return k
}

func newRoot(t *testing.T) signer {
	t.Helper()
	k := ecKey(t)
	return signer{newCert(t, k, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "root"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(time.Hour),
	}, nil, nil), k}
}

func newLeaf(t *testing.T, root signer, k crypto.Signer, notAfter time.Time, usage x509.ExtKeyUsage) signer {
	t.Helper()
	return signer{newCert(t, k, &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "signer"}, EmailAddresses: []string{"a@example.org"},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
		NotBefore: time.Now().Add(-24 * time.Hour), NotAfter: notAfter,
	}, root.cert, root.key), k}
}

func marshal(t *testing.T, v any, params string) []byte {
	t.Helper()
	b, err := asn1.MarshalWithParams(v, params)
	require.NoError(t, err)
	return b
}

func set(b []byte) asn1.RawValue {
	return asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: b}
}

type options struct {
	noAttrs, otherAttrs, twoSigners bool
}

// sign builds the DER of a detached CMS signature over content.
func sign(t *testing.T, s signer, content []byte, o options) []byte {
	t.Helper()
	sum := sha256.Sum256(content)
	attrs := append(marshal(t, attribute{oidContentType, set(marshal(t, oidData, ""))}, ""),
		marshal(t, attribute{oidMessageDigest, set(marshal(t, sum[:], ""))}, "")...)
	signed := attrs
	if o.otherAttrs {
		signed = append(slices.Clone(attrs), marshal(t, attribute{asn1.ObjectIdentifier{1, 2, 3}, set(marshal(t, 1, ""))}, "")...)
	}
	toSign := marshal(t, set(signed), "")
	if o.noAttrs {
		toSign = content
	}
	digest := sha256.Sum256(toSign)
	sig, err := s.key.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err)

	alg := asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	if _, ok := s.key.(*rsa.PrivateKey); ok {
		alg = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	}
	sha := pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}}
	si := signerInfo{
		Version: 1,
		SID: asn1.RawValue{FullBytes: marshal(t, struct {
			Issuer asn1.RawValue
			Serial *big.Int
		}{asn1.RawValue{FullBytes: s.cert.RawIssuer}, s.cert.SerialNumber}, "")},
		DigestAlgorithm:    sha,
		SignatureAlgorithm: pkix.AlgorithmIdentifier{Algorithm: alg},
		Signature:          sig,
	}
	if !o.noAttrs {
		si.SignedAttrs = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: attrs}
	}
	sd := signedData{Version: 1, DigestAlgorithms: set(marshal(t, sha, "")), SignerInfos: []signerInfo{si}}
	sd.ContentInfo.ContentType = oidData
	sd.Certificates = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: s.cert.Raw}
	if o.twoSigners {
		sd.SignerInfos = append(sd.SignerInfos, si)
	}
	return marshal(t, contentInfo{oidSignedData, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: marshal(t, sd, "")}}, "")
}

func block(der []byte) string {
	b := base64.StdEncoding.EncodeToString(der)
	var sb strings.Builder
	sb.WriteString(BeginLine + "\n")
	for len(b) > 64 {
		sb.WriteString(b[:64] + "\n")
		b = b[64:]
	}
	sb.WriteString(b + "\n" + endLine + "\n")
	return sb.String()
}

// indefinite re-encodes every constructed element with an indefinite length and splits octet strings, as BER may.
func indefinite(t *testing.T, der []byte) []byte {
	t.Helper()
	var v asn1.RawValue
	_, err := asn1.Unmarshal(der, &v)
	require.NoError(t, err)
	if !v.IsCompound {
		if der[0] == 0x04 && len(v.Bytes) > 1 {
			half := len(v.Bytes) / 2
			out := append([]byte{0x24, 0x80}, marshal(t, v.Bytes[:half], "")...)
			return append(append(out, marshal(t, v.Bytes[half:], "")...), 0, 0)
		}
		return der
	}
	out := []byte{der[0], 0x80}
	for rest := v.Bytes; len(rest) > 0; {
		var child asn1.RawValue
		rest, err = asn1.Unmarshal(rest, &child)
		require.NoError(t, err)
		// the certificate and the signed attributes stay in DER, as their signatures require
		if v.Class == asn1.ClassContextSpecific && v.Tag == 0 && child.Class == asn1.ClassUniversal && child.Tag == asn1.TagSequence && len(child.Bytes) > 4 && child.Bytes[0] != 0x02 {
			out = append(out, child.FullBytes...)
			continue
		}
		out = append(out, indefinite(t, child.FullBytes)...)
	}
	return append(out, 0, 0)
}

func TestX509Verify(t *testing.T) {
	root := newRoot(t)
	old := roots
	defer func() { roots = old }()
	roots = func() (*x509.CertPool, error) {
		p := x509.NewCertPool()
		p.AddCert(root.cert)
		return p, nil
	}
	email := x509.ExtKeyUsageEmailProtection
	later := time.Now().Add(time.Hour)
	leaf := newLeaf(t, root, ecKey(t), later, email)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	for name, s := range map[string]signer{"ecdsa": leaf, "rsa": newLeaf(t, root, rsaKey, later, email)} {
		res, err := Verify(payload, block(sign(t, s, payload, options{})))
		require.NoError(t, err, name)
		sum := sha256.Sum256(s.cert.Raw)
		assert.Equal(t, Result{Emails: []string{"a@example.org"}, Fingerprint: strings.ToUpper(hex.EncodeToString(sum[:])), CommonName: "signer"}, res, name)
	}

	der := sign(t, leaf, payload, options{})
	ber := indefinite(t, der)
	require.NotEqual(t, der, ber)
	_, err = Verify(payload, block(ber))
	require.NoError(t, err, "BER with indefinite lengths")

	good := block(der)
	deep := []byte{0x05, 0x00}
	for range maxDepth + 2 {
		deep = append(append([]byte{0x30, 0x80}, deep...), 0, 0)
	}
	other := newLeaf(t, newRoot(t), ecKey(t), later, email)
	// a certificate with a made-up modulus above maxRSABits: it is refused at parse, so no real key is needed
	huge := &rsa.PublicKey{N: new(big.Int).SetBit(big.NewInt(1), maxRSABits, 1), E: 65537}
	hugeDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now(), NotAfter: later}, root.cert, huge, root.key)
	require.NoError(t, err)
	hugeCert, err := x509.ParseCertificate(hugeDER)
	require.NoError(t, err)

	for name, c := range map[string]struct{ block, reason string }{
		"RSA key too large": {block(sign(t, signer{hugeCert, leaf.key}, payload, options{})), reasonMalformed},
		"deep":              {block(deep), reasonMalformed},
		"too large":         {block(make([]byte, maxCMSBytes)), reasonMalformed},
		"not base64":        {BeginLine + "\n!!\n" + endLine, reasonMalformed},
		"text before":       {"a line\n" + good, reasonMalformed},
		"text after":        {good + "a line", reasonMalformed},
		"two blocks":        {good + good, reasonMalformed},
		"untrusted":         {block(sign(t, other, payload, options{})), reasonUntrusted},
		"expired":           {block(sign(t, newLeaf(t, root, ecKey(t), time.Now().Add(-time.Hour), email), payload, options{})), reasonUntrusted},
		"server only":       {block(sign(t, newLeaf(t, root, ecKey(t), later, x509.ExtKeyUsageServerAuth), payload, options{})), reasonUntrusted},
		"other content":     {block(sign(t, leaf, []byte("other"), options{})), reasonBadSignature},
		"other attrs":       {block(sign(t, leaf, payload, options{otherAttrs: true})), reasonBadSignature},
		"no signed attrs":   {block(sign(t, leaf, payload, options{noAttrs: true})), reasonBadSignature},
		"two signers":       {block(sign(t, leaf, payload, options{twoSigners: true})), reasonBadSignature},
	} {
		res, err := Verify(payload, c.block)
		require.Error(t, err, name)
		assert.Equal(t, c.reason, res.Reason, name)
	}
}
