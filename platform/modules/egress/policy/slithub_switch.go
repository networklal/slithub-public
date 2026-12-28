// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package policy // slithub: 0004

import (
	"context"
	"crypto/tls"  // slithub: BR-ADMIN-08-001
	"crypto/x509" // slithub: BR-ADMIN-08-001
	"errors"
	"net"
	"net/http"
	"net/url"
)

// This file holds the slithub egress switch of a Policy; policy.go keeps only the tagged hook lines.

// Switch is the per-destination gate of the slithub egress helper.
type Switch interface {
	Check(ctx context.Context, host string) error
	Denied(host string)
	RootCAs() (*x509.CertPool, error) // slithub: BR-ADMIN-08-001
	Failed(host string, err error)    // slithub: BR-ADMIN-08-001
}

func WithSwitch(s Switch) Option { return func(p *Policy) { p.sw = s } }

// CheckSwitch asks the destination switch; nil without one.
func (p *Policy) CheckSwitch(ctx context.Context, host string) error {
	if p.sw == nil {
		return nil
	}
	return p.sw.Check(ctx, host)
}

func (p *Policy) proxyWithSwitch(req *http.Request) (*url.URL, error) {
	if err := p.CheckSwitch(req.Context(), req.URL.Hostname()); err != nil {
		return nil, err
	}
	return p.Proxy(req)
}

// switchDenied tells the switch about a policy refusal at dial; nothing without one.
func (p *Policy) switchDenied(host string) {
	if p.sw != nil {
		p.sw.Denied(host)
	}
}

// SwitchFailed tells the switch about a failed dial or handshake; a policy refusal is logged already (BR-ADMIN-08-001).
func (p *Policy) SwitchFailed(host string, err error) {
	if p.sw != nil && !errors.Is(err, ErrDenied) {
		p.sw.Failed(host, err)
	}
}

// Guard makes t trust the switch's CAs and report its failed dials and handshakes (BR-ADMIN-08-001).
func Guard(t *http.Transport, sw Switch) {
	dial := t.DialContext
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := dial(ctx, network, addr)
		if err != nil && !errors.Is(err, ErrDenied) {
			sw.Failed(addr, err)
		}
		return conn, err
	}
	roots := func() (*x509.CertPool, error) {
		pool, err := sw.RootCAs()
		if err != nil {
			return x509.NewCertPool(), err // trusts nothing
		}
		return pool, nil
	}
	if t.TLSClientConfig == nil {
		t.TLSClientConfig = &tls.Config{}
	}
	// read once: used only for a target behind an outbound proxy, where net/http does not call DialTLSContext
	t.TLSClientConfig.RootCAs, _ = roots()
	dialPlain := t.DialContext
	t.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := dialPlain(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		cfg := t.TLSClientConfig.Clone()
		if cfg.ServerName == "" {
			if cfg.ServerName, _, err = net.SplitHostPort(addr); err != nil {
				_ = conn.Close()
				return nil, err
			}
		}
		if cfg.RootCAs, err = roots(); err != nil {
			_ = conn.Close()
			sw.Failed(addr, err)
			return nil, err
		}
		if t.TLSHandshakeTimeout > 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, t.TLSHandshakeTimeout)
			defer cancel()
		}
		client := tls.Client(conn, cfg)
		if err := client.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			sw.Failed(addr, err)
			return nil, err
		}
		return client, nil
	}
}

// CheckResolved is CheckHostIPs on addresses the caller resolved and will connect to; none refuses (BR-REPO-03-029).
func (p *Policy) CheckResolved(u *url.URL, ips []net.IP) error {
	if len(ips) == 0 {
		return errors.New("the host has no address")
	}
	return p.checkHostIPs(u, ips)
}
