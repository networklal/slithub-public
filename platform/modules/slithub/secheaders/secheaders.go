// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package secheaders sets the instance security headers: Referrer-Policy, HSTS and the HTTPS redirect
// (BR-ADMIN-08-003, contract S6 D2 to D7).
package secheaders

import (
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"

	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/contenthost"
	"gitea.dev/modules/slithub/netaddr"
	"gitea.dev/modules/slithub/registry"
)

var instance = registry.Scope{Kind: registry.ScopeInstance}

// trustedPrefixes parses [security] REVERSE_PROXY_TRUSTED_PROXIES once; a bare IP is a single address (D2, D7).
var trustedPrefixes = sync.OnceValue(func() []netip.Prefix {
	return netaddr.ParsePrefixes(setting.ReverseProxyTrustedProxies)
})

// appHost is the host of ROOT_URL, the only redirect target host (D3).
var appHost = sync.OnceValue(func() string {
	u, err := url.Parse(setting.AppURL)
	if err != nil {
		return ""
	}
	return u.Host
})

func trustedPeer(req *http.Request) bool {
	return setting.ReverseProxyLimit > 0 && netaddr.Contains(trustedPrefixes(), req.RemoteAddr)
}

// forwardedProto is the first X-Forwarded-Proto value in lower case, "" unless the peer is trusted (D2).
func forwardedProto(req *http.Request) string {
	v := req.Header.Get("X-Forwarded-Proto")
	if v == "" || !trustedPeer(req) {
		return ""
	}
	first, _, _ := strings.Cut(v, ",")
	return strings.ToLower(strings.TrimSpace(first))
}

// IsHTTPS reports whether the request arrived over TLS, directly or at a trusted proxy (D2).
func IsHTTPS(req *http.Request) bool {
	return req.TLS != nil || forwardedProto(req) == "https"
}

// Middleware sets Referrer-Policy on every response, redirects plain-HTTP visitors (D3) and sends HSTS on
// HTTPS responses (D4); registry values are read at each request (R9).
func Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(resp http.ResponseWriter, req *http.Request) {
		resp.Header().Set("Referrer-Policy", registry.String(registry.KeySecurityReferrerPolicy, instance))
		if req.TLS == nil && forwardedProto(req) == "http" && registry.Bool(registry.KeySecurityTLSRedirect, instance) {
			host := appHost()
			if contenthost.IsContentHost(req) { // contract S50 D21: never to the main host, never to the request Host
				host = contenthost.Base().Host
			} else if contenthost.IsRegistryHost(req) { // contract S50b 4.2: the registry redirect stays there too
				host = contenthost.RegistryBase().Host
			}
			if host != "" {
				http.Redirect(resp, req, "https://"+host+req.URL.RequestURI(), http.StatusPermanentRedirect)
				return
			}
		}
		if IsHTTPS(req) {
			v := "max-age=" + strconv.FormatInt(registry.Int(registry.KeyHstsMaxAgeSeconds, instance), 10)
			if registry.Bool(registry.KeyHstsIncludeSubdomains, instance) {
				v += "; includeSubDomains"
			}
			resp.Header().Set("Strict-Transport-Security", v)
		}
		next.ServeHTTP(resp, req)
	})
}
