// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package egress is the slithub egress helper: one switch per outbound destination, off by default,
// read on every call and logged.
package egress

import (
	"context"
	"crypto/x509" // slithub: BR-ADMIN-08-001
	"fmt"
	"net/http" // slithub: BR-ADMIN-08-001
	"net/url"
	"strings"
	"sync" // slithub: BR-ADMIN-08-001

	"gitea.dev/modules/egress/policy"
	"gitea.dev/modules/log"
	"gitea.dev/modules/slithub/netaddr"
	"gitea.dev/modules/slithub/registry"
)

// Destination names one kind of outbound path.
type Destination string

const (
	DestWebhook   Destination = "webhook"
	DestMigration Destination = "migration"
	DestLFS       Destination = "lfs"
	DestGit       Destination = "git"
	DestOpenID    Destination = "openid"
	DestOAuth2    Destination = "oauth2"
	DestAvatar    Destination = "avatar"
	DestLDAP      Destination = "ldap"
	DestSMTP      Destination = "smtp"
	DestMailer    Destination = "mailer"
	DestPackages  Destination = "packages" // BR-ADMIN-03-029
	DestBackup    Destination = "backup"   // BR-ADMIN-06-008
)

// All lists every destination.
var All = []Destination{DestWebhook, DestMigration, DestLFS, DestGit, DestOpenID, DestOAuth2, DestAvatar, DestLDAP, DestSMTP, DestMailer, DestPackages, DestBackup}

// ErrEgressOff is returned while a destination's switch is off; it wraps policy.ErrDenied.
var ErrEgressOff = fmt.Errorf("%w: outbound destination is switched off", policy.ErrDenied)

// Key is the registry key of the destination's switch.
func (d Destination) Key() string { return "egress." + string(d) + "_enabled" }

// On reads the switch without logging; a destination with no registry entry is off.
func (d Destination) On() bool {
	_, known := registry.Lookup(d.Key())
	on, _ := registry.Resolve(d.Key(), registry.Scope{Kind: registry.ScopeInstance}).Value.(bool)
	return known && on
}

// Check reads the switch on every call and logs one line; a destination with no registry entry is refused.
func (d Destination) Check(_ context.Context, host string) error {
	h := bareHost(host)
	if !d.On() {
		log.Warn("slithub egress: dest=%s host=%s outcome=switch_off", d, h)
		RefusedTotal.WithLabelValues(string(d), "switch_off").Inc()
		return fmt.Errorf("%w: %s (%s)", ErrEgressOff, d, d.Key())
	}
	log.Info("slithub egress: dest=%s host=%s outcome=switch_on", d, h)
	return nil
}

// Denied logs a policy refusal at dial.
func (d Destination) Denied(host string) {
	log.Warn("slithub egress: dest=%s host=%s outcome=policy_denied", d, bareHost(host))
	RefusedTotal.WithLabelValues(string(d), "policy_denied").Inc()
}

// bareHost strips scheme, credentials, port, path and query, so only the host reaches the log.
func bareHost(s string) string {
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil {
			s = u.Hostname()
		} else {
			s = "-"
		}
	} else {
		s = s[strings.LastIndex(s, "@")+1:] // X-03: no credentials reach the log
		if i := strings.IndexAny(s, "/?"); i >= 0 {
			s = s[:i]
		}
		s = netaddr.Host(s)
	}
	if s == "" {
		return "-"
	}
	return s
}

// RootCAs is the system store plus egress.ca_bundle, read on every call; nil means the system store alone.
func (d Destination) RootCAs() (*x509.CertPool, error) { // slithub: BR-ADMIN-08-001
	bundle := registry.String(registry.KeyEgressCABundle, registry.Scope{Kind: registry.ScopeInstance})
	if bundle == "" {
		return nil, nil
	}
	certs, err := registry.ParseCABundle(bundle)
	if err != nil {
		return nil, err
	}
	pool, err := x509.SystemCertPool()
	if err != nil {
		return nil, err
	}
	for _, c := range certs {
		pool.AddCert(c)
	}
	return pool, nil
}

// Failed logs one failed dial or handshake. The reason is quoted: a peer's certificate can put text into it.
func (d Destination) Failed(host string, err error) { // slithub: BR-ADMIN-08-001
	log.Warn("slithub egress: dest=%s host=%s outcome=failed reason=%.300q", d, bareHost(host), err.Error())
}

// GuardDefaultTransport gives http.DefaultTransport, which the sign-in providers use, the same trust and failure
// log; once per process.
var GuardDefaultTransport = sync.OnceValue(func() error { // slithub: BR-ADMIN-08-001
	t, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return fmt.Errorf("the default HTTP transport is a %T", http.DefaultTransport)
	}
	policy.Guard(t, DestOAuth2)
	return nil
})
