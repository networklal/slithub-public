// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ipallow

import (
	"context"
	"net/http"
	"net/netip"

	"gitea.dev/modules/slithub/netaddr"
)

type addrKey struct{}

// WithAddr returns ctx carrying the client address addr ("" when unknown).
func WithAddr(ctx context.Context, addr string) context.Context {
	return context.WithValue(ctx, addrKey{}, Normalize(addr))
}

// AddrFrom is the client address of the request of ctx, "" when unknown.
func AddrFrom(ctx context.Context) string {
	s, _ := ctx.Value(addrKey{}).(string)
	return s
}

// Normalize is the unmapped address of addr ("host:port" or a bare address) without a zone, "" when it is no IP.
func Normalize(addr string) string {
	a, err := netip.ParseAddr(netaddr.Host(addr))
	if err != nil {
		return ""
	}
	return a.Unmap().WithZone("").String()
}

// Middleware stores the request remote address, after the trusted-proxy handling of ProtocolMiddlewares, in the
// request context (Reading (d)); every mount of NormalRoutes runs it.
func Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		next.ServeHTTP(w, req.WithContext(WithAddr(req.Context(), req.RemoteAddr)))
	})
}

// The prefix lengths a logged address is cut to (Reading (m)).
const (
	maskV4Bits = 24
	maskV6Bits = 64
)

// Masked is addr masked for the log: IPv4 to /24, IPv6 to /64 (Reading (m)).
func Masked(addr string) string {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return "-"
	}
	bits := maskV6Bits
	if a.Is4() {
		bits = maskV4Bits
	}
	p, err := a.Prefix(bits)
	if err != nil {
		return "-"
	}
	return p.String()
}
