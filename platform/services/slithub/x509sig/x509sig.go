// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package x509sig verifies the S/MIME (CMS, RFC 5652) signature Git writes with gpg.format=x509, against the
// system certificate store (BR-REPO-06-021, contract W18-REPO06b D8). No account lookup, no revocation lists.
package x509sig

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	_ "crypto/sha512" // SHA-384 and SHA-512
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"math/big"
	"slices"
	"strings"
	"time"
)

const (
	// BeginLine starts an X.509 signature block.
	BeginLine = "-----BEGIN SIGNED MESSAGE-----"
	endLine   = "-----END SIGNED MESSAGE-----"

	maxCMSBytes = 64 << 10 // the signature block of one object, and its DER form
	maxDepth    = 32       // nesting of the BER input
	// maxRSABits bounds the work an untrusted certificate can ask for: the signature is checked before the chain
	maxRSABits = 8192

	reasonMalformed    = "slithub.x509.malformed"
	reasonBadSignature = "slithub.x509.bad_signature"
	reasonUntrusted    = "slithub.x509.untrusted"
)

// Result of Verify: the signer certificate on success, Reason (a locale key) on failure.
type Result struct {
	Emails      []string
	Fingerprint string
	CommonName  string
	Reason      string
}

// roots is a variable so a test can trust its own root.
var roots = x509.SystemCertPool

var (
	oidSignedData    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidData          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidContentType   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidMessageDigest = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}

	digests = map[string]crypto.Hash{
		"2.16.840.1.101.3.4.2.1": crypto.SHA256,
		"2.16.840.1.101.3.4.2.2": crypto.SHA384,
		"2.16.840.1.101.3.4.2.3": crypto.SHA512,
	}
	// signature algorithms; 0 means the digest algorithm of the signer decides
	rsaAlgorithms = map[string]crypto.Hash{
		"1.2.840.113549.1.1.1": 0, "1.2.840.113549.1.1.11": crypto.SHA256,
		"1.2.840.113549.1.1.12": crypto.SHA384, "1.2.840.113549.1.1.13": crypto.SHA512,
	}
	ecdsaAlgorithms = map[string]crypto.Hash{
		"1.2.840.10045.2.1": 0, "1.2.840.10045.4.3.2": crypto.SHA256,
		"1.2.840.10045.4.3.3": crypto.SHA384, "1.2.840.10045.4.3.4": crypto.SHA512,
	}
)

type contentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,tag:0"`
}

type signedData struct {
	Version          int
	DigestAlgorithms asn1.RawValue
	ContentInfo      struct {
		ContentType asn1.ObjectIdentifier
		Content     asn1.RawValue `asn1:"explicit,optional,tag:0"`
	}
	Certificates asn1.RawValue `asn1:"optional,tag:0"`
	CRLs         asn1.RawValue `asn1:"optional,tag:1"`
	SignerInfos  []signerInfo  `asn1:"set"`
}

type signerInfo struct {
	Version            int
	SID                asn1.RawValue
	DigestAlgorithm    pkix.AlgorithmIdentifier
	SignedAttrs        asn1.RawValue `asn1:"optional,tag:0"`
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          []byte
	UnsignedAttrs      asn1.RawValue `asn1:"optional,tag:1"`
}

type attribute struct {
	Type   asn1.ObjectIdentifier
	Values asn1.RawValue
}

// Verify checks that armored is a detached signature over payload by a certificate that chains to a trusted root.
func Verify(payload []byte, armored string) (Result, error) {
	fail := func(reason string, err error) (Result, error) { return Result{Reason: reason}, err }

	der, err := decode(armored)
	if err != nil {
		return fail(reasonMalformed, err)
	}
	sd, certs, err := parse(der)
	if err != nil {
		return fail(reasonMalformed, err)
	}
	signer, err := checkSignature(payload, sd, certs)
	if err != nil {
		return fail(reasonBadSignature, err)
	}

	pool, err := roots()
	if err != nil {
		return fail(reasonUntrusted, err)
	}
	intermediates := x509.NewCertPool()
	for _, c := range certs {
		if c != signer {
			intermediates.AddCert(c)
		}
	}
	if _, err := signer.Verify(x509.VerifyOptions{
		Roots:         pool,
		Intermediates: intermediates,
		CurrentTime:   time.Now(),
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection},
	}); err != nil {
		return fail(reasonUntrusted, err)
	}
	sum := sha256.Sum256(signer.Raw)
	return Result{Emails: signer.EmailAddresses, Fingerprint: strings.ToUpper(hex.EncodeToString(sum[:])), CommonName: signer.Subject.CommonName}, nil
}

// decode returns the DER of the one block that armored holds.
func decode(armored string) ([]byte, error) {
	if len(armored) > maxCMSBytes {
		return nil, errors.New("signature block too large")
	}
	s, begins := strings.CutPrefix(strings.TrimSpace(armored), BeginLine)
	s, ends := strings.CutSuffix(s, endLine)
	if !begins || !ends {
		return nil, errors.New("not one signature block")
	}
	ber, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		return nil, err
	}
	der, rest, err := toDER(ber, 0)
	if err != nil {
		return nil, err
	}
	if len(rest) > 0 || len(der) > maxCMSBytes {
		return nil, errors.New("trailing data or too large")
	}
	return der, nil
}

// toDER rewrites the first BER element of in with definite lengths, joining constructed octet strings (gpgsm writes
// CMS that way; encoding/asn1 reads DER only). DER input comes out unchanged.
func toDER(in []byte, depth int) (out, rest []byte, err error) {
	bad := errors.New("malformed BER")
	if depth > maxDepth || len(in) < 2 || in[0]&0x1f == 0x1f {
		return nil, nil, bad
	}
	tag, constructed := in[0], in[0]&0x20 != 0
	length, in := int(in[1]), in[2:]
	indefinite := length == 0x80
	if length > 0x80 {
		n := length - 0x80
		if n > 3 || n > len(in) {
			return nil, nil, bad
		}
		length = 0
		for _, b := range in[:n] {
			length = length<<8 | int(b)
		}
		in = in[n:]
	}
	var content []byte
	switch {
	case indefinite && !constructed:
		return nil, nil, bad
	case !indefinite && length > len(in):
		return nil, nil, bad
	case !constructed:
		content, rest = in[:length], in[length:]
	default:
		body := in
		if !indefinite {
			body, rest = in[:length], in[length:]
		}
		for {
			if indefinite && len(body) >= 2 && body[0] == 0 && body[1] == 0 {
				rest = body[2:]
				break
			}
			if !indefinite && len(body) == 0 {
				break
			}
			var child []byte
			if child, body, err = toDER(body, depth+1); err != nil {
				return nil, nil, err
			}
			if tag == 0x24 { // constructed OCTET STRING: keep the content of each part only
				var part asn1.RawValue
				if _, err := asn1.Unmarshal(child, &part); err != nil || child[0] != 0x04 {
					return nil, nil, bad
				}
				child = part.Bytes
			}
			content = append(content, child...)
		}
		if tag == 0x24 {
			tag = 0x04
		}
	}
	out = []byte{tag}
	if n := len(content); n < 0x80 {
		out = append(out, byte(n))
	} else {
		size := big.NewInt(int64(n)).Bytes()
		out = append(append(out, byte(0x80+len(size))), size...)
	}
	return append(out, content...), rest, nil
}

func parse(der []byte) (*signedData, []*x509.Certificate, error) {
	var ci contentInfo
	if rest, err := asn1.Unmarshal(der, &ci); err != nil || len(rest) > 0 || !ci.ContentType.Equal(oidSignedData) {
		return nil, nil, errors.New("not CMS SignedData")
	}
	sd := new(signedData)
	if rest, err := asn1.Unmarshal(ci.Content.Bytes, sd); err != nil || len(rest) > 0 {
		return nil, nil, errors.New("malformed SignedData")
	}
	var certs []*x509.Certificate
	for rest := sd.Certificates.Bytes; len(rest) > 0; {
		var raw asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &raw); err != nil {
			return nil, nil, err
		}
		c, err := x509.ParseCertificate(raw.FullBytes)
		if err != nil {
			continue
		}
		if key, ok := c.PublicKey.(*rsa.PublicKey); ok && key.N.BitLen() > maxRSABits {
			return nil, nil, errors.New("RSA key too large")
		}
		certs = append(certs, c)
	}
	return sd, certs, nil
}

// checkSignature returns the signer certificate when its signature covers the payload.
func checkSignature(payload []byte, sd *signedData, certs []*x509.Certificate) (*x509.Certificate, error) {
	if len(sd.ContentInfo.Content.FullBytes) > 0 || len(sd.SignerInfos) != 1 {
		return nil, errors.New("not a detached signature of one signer")
	}
	si := sd.SignerInfos[0]
	hash, ok := digests[si.DigestAlgorithm.Algorithm.String()]
	if !ok || len(si.SignedAttrs.FullBytes) == 0 {
		return nil, errors.New("unsupported digest or no signed attributes")
	}

	var contentType asn1.ObjectIdentifier
	var messageDigest []byte
	for rest := si.SignedAttrs.Bytes; len(rest) > 0; {
		var a attribute
		var err error
		if rest, err = asn1.Unmarshal(rest, &a); err != nil {
			return nil, err
		}
		switch {
		case a.Type.Equal(oidContentType):
			_, err = asn1.Unmarshal(a.Values.Bytes, &contentType)
		case a.Type.Equal(oidMessageDigest):
			_, err = asn1.Unmarshal(a.Values.Bytes, &messageDigest)
		}
		if err != nil {
			return nil, err
		}
	}
	h := hash.New()
	h.Write(payload)
	if !contentType.Equal(oidData) || !bytes.Equal(messageDigest, h.Sum(nil)) {
		return nil, errors.New("signed attributes do not match the content")
	}

	i := slices.IndexFunc(certs, func(c *x509.Certificate) bool { return identifies(si.SID, c) })
	if i < 0 {
		return nil, errors.New("no certificate of the signer")
	}
	// the signature covers the attributes encoded as SET OF, not with their implicit tag (RFC 5652 5.4)
	attrs := slices.Clone(si.SignedAttrs.FullBytes)
	attrs[0] = 0x31
	h = hash.New()
	h.Write(attrs)
	sum := h.Sum(nil)

	alg := si.SignatureAlgorithm.Algorithm.String()
	switch key := certs[i].PublicKey.(type) {
	case *rsa.PublicKey:
		if want, ok := rsaAlgorithms[alg]; ok && (want == 0 || want == hash) {
			return certs[i], rsa.VerifyPKCS1v15(key, hash, sum, si.Signature)
		}
	case *ecdsa.PublicKey:
		if want, ok := ecdsaAlgorithms[alg]; ok && (want == 0 || want == hash) && ecdsa.VerifyASN1(key, sum, si.Signature) {
			return certs[i], nil
		}
	}
	return nil, errors.New("signature does not verify")
}

// identifies reports whether the signer identifier (issuer and serial, or subject key identifier) names c.
func identifies(sid asn1.RawValue, c *x509.Certificate) bool {
	if sid.Class == asn1.ClassContextSpecific && sid.Tag == 0 {
		return len(c.SubjectKeyId) > 0 && bytes.Equal(sid.Bytes, c.SubjectKeyId)
	}
	var ias struct {
		Issuer asn1.RawValue
		Serial *big.Int
	}
	_, err := asn1.Unmarshal(sid.FullBytes, &ias)
	return err == nil && bytes.Equal(ias.Issuer.FullBytes, c.RawIssuer) && ias.Serial.Cmp(c.SerialNumber) == 0
}
