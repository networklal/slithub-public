// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package netaddr is the one parser of client addresses and address lists (X4-31, X4-34).
package netaddr

import (
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
)

// Host is the host of a "host:port" value, else the value itself.
func Host(addr string) string {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return addr
}

// Prefix is the per-client key of addr: an IPv4 address unchanged, an IPv6 address as its masked prefix of v6Bits
// ("2001:db8:1:2::/64"; at 128 bits the bare address), a v4-mapped IPv6 address unmapped, a non-IP value as its host (X4-31).
func Prefix(addr string, v6Bits int) string {
	h := Host(addr)
	a, err := netip.ParseAddr(h)
	if err != nil {
		return h
	}
	a = a.Unmap().WithZone("")
	if a.Is4() || v6Bits >= a.BitLen() { // a full-length prefix is the address itself, keyed as before X4-31
		return a.String()
	}
	p, err := a.Prefix(v6Bits)
	if err != nil {
		return a.String()
	}
	return p.String()
}

// ParsePrefixes parses a list of CIDRs (masked) and bare IPs (single addresses); invalid items are skipped.
func ParsePrefixes(items []string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range items {
		s = strings.TrimSpace(s)
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Masked())
		} else if a, err := netip.ParseAddr(s); err == nil {
			a = a.Unmap()
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	return out
}

// Contains reports whether the (unmapped) host of addr lies in one of ps.
func Contains(ps []netip.Prefix, addr string) bool {
	a, err := netip.ParseAddr(Host(addr))
	if err != nil {
		return false
	}
	a = a.Unmap().WithZone("")
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// WithoutRealIP deletes X-Real-IP before mw runs, so the forwarded address comes only from X-Forwarded-For
// (chi-middleware/proxy takes X-Real-IP first, unvalidated; X4-34).
func WithoutRealIP(mw func(http.Handler) http.Handler) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		h := mw(next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.Header.Del("X-Real-Ip")
			h.ServeHTTP(w, r)
		})
	}
}

// SSHClient is the client address of an SSH_CONNECTION value ("client port server port"), "" when it holds none
// (BR-ORG-04-018).
func SSHClient(sshConnection string) string {
	f := strings.Fields(sshConnection)
	if len(f) == 0 {
		return ""
	}
	a, err := netip.ParseAddr(f[0])
	if err != nil {
		return ""
	}
	return a.Unmap().WithZone("").String()
}

// SSHConnection is the SSH_CONNECTION value OpenSSH sets, built from the addresses of a connection of the built-in
// server (BR-ORG-04-018).
func SSHConnection(remote, local net.Addr) string {
	part := func(a net.Addr) string {
		if a == nil {
			return "- 0"
		}
		ap, err := netip.ParseAddrPort(a.String())
		if err != nil {
			return Host(a.String()) + " 0"
		}
		return ap.Addr().Unmap().WithZone("").String() + " " + strconv.Itoa(int(ap.Port()))
	}
	return part(remote) + " " + part(local)
}
