// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
)

// Operations keys (contract S48 section 3).
const (
	// KeyInstanceSize is the configured deployment size the self check compares against (BR-ADMIN-04-009).
	KeyInstanceSize = "instance.size"
	// KeyLogforwardCABundle holds the PEM CA certificates of log writers with PROTOCOL=tls (BR-ADMIN-07-004).
	KeyLogforwardCABundle = "logforward.ca_bundle"
)

const (
	// UnitInstanceSize is the Unit of instance.size: one of the sizes of the requirements table.
	UnitInstanceSize = "size"
	// KeyEgressCABundle holds the CAs that outbound calls trust beside the system store. // slithub: BR-ADMIN-08-001
	KeyEgressCABundle = "egress.ca_bundle" // slithub: BR-ADMIN-08-001
	// UnitPEM is the Unit of logforward.ca_bundle: PEM text of public certificates.
	UnitPEM = "PEM"
)

// Instance sizes (D4, D5).
const (
	SizeTrial      = "trial"
	SizeSingleNode = "single_node"
	SizeLarge      = "large"
)

// maxCABundleBytes bounds the stored bundle (internal robustness constant, A-50, D11).
const maxCABundleBytes = 256 * 1024

// CABundleReport is what the receiver half of one write did, for the message of that write.
type CABundleReport struct {
	Off     bool // forwarding was switched off, nothing was dialled
	Checked int  // receivers that verified
}

type caBundleReportKey struct{}

// WithCABundleReport returns a context that collects the report of the writes made with it.
func WithCABundleReport(ctx context.Context) (context.Context, *CABundleReport) {
	r := &CABundleReport{}
	return context.WithValue(ctx, caBundleReportKey{}, r), r
}

// CABundleReportFrom returns the report of ctx, or one that nobody reads.
func CABundleReportFrom(ctx context.Context) *CABundleReport {
	if r, ok := ctx.Value(caBundleReportKey{}).(*CABundleReport); ok {
		return r
	}
	return &CABundleReport{}
}

// CABundleVerify is the receiver half of the bundle check (D11 (2)); modules/slithub/egress sets it in init.
// Never called from Check or Validate: only the service write paths call it (verifyOnWrite). Nil in a CLI without egress.
var CABundleVerify func(ctx context.Context, pem string) error

// ParseCABundle is the parse half of the bundle check (D11 (1)): the text is certificate PEM blocks and whitespace
// only, without headers, and every certificate is a CA. The text is stored and audited as given, so nothing
// else may pass. Refusals never quote the input. No network, no time.
func ParseCABundle(text string) ([]*x509.Certificate, error) {
	if len(text) > maxCABundleBytes {
		return nil, fmt.Errorf("the bundle is larger than %d bytes", maxCABundleBytes)
	}
	var certs []*x509.Certificate
	rest := bytes.TrimSpace([]byte(text))
	for n := 1; len(rest) > 0; n++ {
		refuse := func(why string) error { return fmt.Errorf("block %d is not a CA certificate: %s", n, why) }
		b, next := pem.Decode(rest)
		// pem.Decode skips text and blocks it cannot read: the block has to start here and be the only one consumed
		if b == nil || !bytes.HasPrefix(rest, []byte("-----BEGIN ")) || bytes.Count(rest[:len(rest)-len(next)], []byte("-----BEGIN ")) != 1 {
			return nil, refuse("unexpected content")
		}
		if len(b.Headers) != 0 {
			return nil, refuse("PEM headers are not allowed")
		}
		if b.Type != "CERTIFICATE" {
			return nil, refuse("PEM type is not CERTIFICATE")
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, refuse("invalid certificate")
		}
		if !c.IsCA {
			return nil, refuse("supply only CA certificates")
		}
		certs = append(certs, c)
		rest = bytes.TrimSpace(next)
	}
	if len(certs) == 0 {
		return nil, errors.New("the bundle holds no CA certificate")
	}
	return certs, nil
}

func checkCABundle(v any) error {
	s := v.(string)
	if s == "" {
		return nil
	}
	if _, err := ParseCABundle(s); err != nil {
		return fmt.Errorf("rule ca_bundle: %w", err)
	}
	return nil
}

func init() {
	register(
		&Entry{
			Key: KeyInstanceSize, Unit: UnitInstanceSize, Kind: KindValue, Type: TypeString,
			Description: "Configured deployment size that the self check compares against: trial, single_node or large (BR-ADMIN-04-009).",
			Default:     func() any { return SizeTrial }, Scopes: []ScopeKind{ScopeInstance}, AdminOnly: true,
			Enum: []string{SizeTrial, SizeSingleNode, SizeLarge},
		},
		&Entry{
			Key: KeyLogforwardCABundle, Unit: UnitPEM, Kind: KindValue, Type: TypeString,
			Description: "PEM CA certificates that log writers with PROTOCOL=tls trust; checked against the tls receivers on save while egress.logforward_enabled is on (BR-ADMIN-07-004).",
			Default:     func() any { return "" }, Scopes: []ScopeKind{ScopeInstance}, AdminOnly: true, Check: checkCABundle,
		},
		&Entry{ // slithub: BR-ADMIN-08-001
			Key: KeyEgressCABundle, Unit: UnitPEM, Kind: KindValue, Type: TypeString,
			Description: "PEM CA certificates that outbound integration, webhook and sign-in calls trust in addition to the system store (BR-ADMIN-08-001).",
			Default:     func() any { return "" }, Scopes: []ScopeKind{ScopeInstance}, AdminOnly: true, Check: checkCABundle,
		},
	)
}
