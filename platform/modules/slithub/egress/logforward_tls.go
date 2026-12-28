// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package egress

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"syscall"
	"time"

	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/registry"
)

// tlsDialTimeout bounds the save-time and the connect dial of a tls receiver (internal robustness constant, A-50, D10).
const tlsDialTimeout = 5 * time.Second

// TLSReceiver is one conn log writer with PROTOCOL=tls (D12).
type TLSReceiver struct {
	Name, Addr string
}

// Host is the bare host of the receiver, the only part of its address a page or message shows.
func (r TLSReceiver) Host() string { return bareHost(r.Addr) }

// tlsReceivers is replaced by tests (the writer list stubbed).
var tlsReceivers = TLSReceivers

func init() {
	log.SlithubTLSDial = TLSDial
	registry.CABundleVerify = VerifyCABundle
}

// TLSReceivers lists the conn writers with PROTOCOL=tls of the running log manager, deduplicated by writer name (D12).
func TLSReceivers() []TLSReceiver {
	seen := map[string]bool{}
	var out []TLSReceiver
	for _, l := range log.GetManager().DumpLoggers() {
		lm, _ := l.(map[string]any)
		ws, _ := lm["EventWriters"].(map[string]any)
		for name, w := range ws {
			wm, _ := w.(map[string]any)
			opt, _ := wm["WriterOption"].(map[string]any)
			if wm["WriterType"] != "conn" || opt["Protocol"] != "tls" || seen[name] {
				continue
			}
			seen[name] = true
			addr, _ := opt["Addr"].(string)
			out = append(out, TLSReceiver{Name: name, Addr: addr})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// caPool builds the roots from the bundle only, never the system pool (D10).
func caPool(text string) (*x509.CertPool, error) {
	certs, err := registry.ParseCABundle(text)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	for _, c := range certs {
		pool.AddCert(c)
	}
	return pool, nil
}

func dialTLS(addr string, pool *x509.CertPool) (*tls.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	return tls.DialWithDialer(&net.Dialer{Timeout: tlsDialTimeout}, "tcp", addr,
		&tls.Config{ServerName: host, RootCAs: pool, MinVersion: tls.VersionTLS12})
}

// TLSDial is the dial of a conn writer with PROTOCOL=tls (hook in modules/log): egress check, then the bundle,
// read and parsed at each connect (D14). An empty bundle fails closed.
func TLSDial(addr string) (net.Conn, error) {
	if err := ConnAllowed(addr); err != nil {
		return nil, err
	}
	text := registry.String(registry.KeyLogforwardCABundle, registry.Scope{Kind: registry.ScopeInstance})
	if text == "" {
		return nil, errors.New("log forwarding over tls: no CA bundle (logforward.ca_bundle)")
	}
	pool, err := caPool(text)
	if err != nil {
		return nil, fmt.Errorf("log forwarding over tls: %w", err)
	}
	return dialTLS(addr, pool)
}

// maxRefusalRunes bounds the peer-controlled text of a refusal (internal robustness constant, A-50).
const maxRefusalRunes = 512

// VerifyCABundle is the receiver half of the bundle check (D11 (2)): while egress.logforward_enabled is on, it dials
// every tls receiver once with the bundle's pool; every chain must verify. The egress check runs again before each
// dial, so switching off during the check refuses the save. What it did goes into the report of ctx.
func VerifyCABundle(ctx context.Context, text string) error {
	pool, err := caPool(text)
	if err != nil {
		return fmt.Errorf("rule ca_bundle: %w", err)
	}
	report := registry.CABundleReportFrom(ctx)
	if !DestLogForward.On() {
		report.Off = true
		return nil
	}
	for _, r := range tlsReceivers() {
		if _, _, err := net.SplitHostPort(r.Addr); err != nil {
			return refusal(r.Name, "invalid address", "the address is not host:port")
		}
		if ConnAllowed(r.Addr) != nil {
			return refusal(r.Name, r.Host(), "not checked, the egress check refused the dial")
		}
		c, err := dialTLS(r.Addr, pool)
		if err != nil {
			why := reason(err)
			var ve *tls.CertificateVerificationError
			if errors.As(err, &ve) && len(ve.UnverifiedCertificates) > 0 {
				why += "; peer subject " + ve.UnverifiedCertificates[0].Subject.String()
			}
			return refusal(r.Name, r.Host(), why)
		}
		_ = c.Close()
		report.Checked++
	}
	return nil
}

// refusal names the receiver and a fixed reason, bounded because a peer subject is part of it.
func refusal(name, host, why string) error {
	msg := []rune(fmt.Sprintf("rule ca_bundle: receiver %s (%s): %s", name, host, why))
	if len(msg) > maxRefusalRunes {
		msg = append(msg[:maxRefusalRunes], '.', '.', '.')
	}
	return errors.New(string(msg))
}

// reason is the fixed text of a failed dial. It never returns a raw error: those can carry the configured address.
func reason(err error) string {
	var ve *tls.CertificateVerificationError
	if errors.As(err, &ve) {
		var ua x509.UnknownAuthorityError
		var he x509.HostnameError
		switch {
		case errors.As(ve.Err, &ua):
			return "certificate signed by unknown authority"
		case errors.As(ve.Err, &he):
			return "the certificate does not match the host"
		}
		return "the certificate is not valid"
	}
	var de *net.DNSError
	if errors.As(err, &de) {
		return "the host name does not resolve"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "no TLS handshake within " + tlsDialTimeout.String()
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return "connection refused"
	}
	return "the TLS connection failed"
}

// CABundleFingerprints are the SHA-256 fingerprints (hex) of the certificates of a bundle; empty when it does not parse.
func CABundleFingerprints(text string) []string {
	if strings.TrimSpace(text) == "" {
		return []string{}
	}
	certs, err := registry.ParseCABundle(text)
	if err != nil {
		return []string{}
	}
	out := make([]string, 0, len(certs))
	for _, c := range certs {
		sum := sha256.Sum256(c.Raw)
		out = append(out, hex.EncodeToString(sum[:]))
	}
	return out
}
