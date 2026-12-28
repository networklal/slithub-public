// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package contenthost decides which answers of user content leave the main origin and how (BR-ADMIN-08-011,
// contract S50).
package contenthost

import (
	"context"
	"mime"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"gitea.dev/modules/reqctx"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
)

// SandboxPolicy is the policy of content-host answers: the text of serveHeaderCspDefault in modules/httplib.
const SandboxPolicy = "sandbox allow-scripts allow-modals allow-popups allow-downloads"

// frameDestinations are the Sec-Fetch-Dest values whose answer a page of the main origin embeds (D6).
var frameDestinations = []string{"iframe", "embed", "object"}

func serverKey(name string) string {
	if setting.CfgProvider == nil {
		return ""
	}
	return strings.TrimSpace(setting.CfgProvider.Section("server").Key(name).String())
}

func configuredHost() string {
	// Fold ASCII case without turning invalid Unicode characters into valid DNS letters.
	return strings.Map(func(c rune) rune {
		if c >= 'A' && c <= 'Z' {
			return c + ('a' - 'A')
		}
		return c
	}, serverKey("SLITHUB_CONTENT_HOST"))
}

// validHost requires a DNS subdomain of the instance domain other than the application host (D3).
func validHost(h string) bool {
	const maxHostnameLength, maxLabelLength = 253, 63 // DNS hostname limits in bytes
	if len(h) > maxHostnameLength || !strings.HasSuffix(h, "."+strings.ToLower(setting.AppDomain)) {
		return false
	}
	for label := range strings.SplitSeq(h, ".") {
		if len(label) == 0 || len(label) > maxLabelLength || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	app, err := url.Parse(setting.AppURL)
	return err != nil || !strings.EqualFold(app.Hostname(), h)
}

// Host is the content host, "" when none is configured or the configured one is not valid: an invalid value must
// never turn the main host into the content host.
func Host() string {
	if h := configuredHost(); validHost(h) {
		return h
	}
	return ""
}

// Base is AppURL with the host replaced by the content host, nil without one. Never built from a request.
func Base() *url.URL {
	return baseOf(Host())
}

func baseOf(h string) *url.URL {
	u, err := url.Parse(setting.AppURL)
	if h == "" || err != nil {
		return nil
	}
	if port := u.Port(); port != "" {
		h = net.JoinHostPort(h, port)
	}
	u.Host = h
	return u
}

// On reports the switch security.subdomain_isolation.
func On() bool {
	return registry.Bool(registry.KeySecuritySubdomainIsolation, registry.Scope{Kind: registry.ScopeInstance})
}

// IsContentHost reports whether r came in for the content host while the switch is on.
func IsContentHost(r *http.Request) bool {
	h := Host()
	return h != "" && On() && requestHostIs(r, h)
}

// requestHostIs compares the request host without its port.
func requestHostIs(r *http.Request, h string) bool {
	got, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		got = r.Host
	}
	return strings.EqualFold(got, h)
}

// IsContentPath reports whether the routed path (after the group-tree rewrite) serves user content (D4).
func IsContentPath(routePath string) bool {
	s := strings.Split(strings.Trim(routePath, "/"), "/")
	n := len(s)
	if n < 2 {
		return false
	}
	switch s[0] {
	case "attachments":
		return n == 2
	case "api", "v2", "-", "assets": // other routers, never a repository
		return false
	}
	if n < 3 {
		return false
	}
	switch s[2] {
	case "raw", "media", "render":
		return true
	case "wiki":
		return n > 3 && s[3] == "raw"
	case "attachments":
		return n == 4
	case "issues", "pulls":
		return n == 6 && s[4] == "attachments"
	case "releases":
		// releases/download serves the asset itself (RedirectDownload calls ServeAttachment)
		return (n == 5 && s[3] == "attachments") || (n == 6 && s[3] == "download")
	}
	return false
}

type (
	hostKey   struct{}
	signedKey struct{}
	rawKey    struct{}
)

// WithContentHost marks a request the host rule accepted as one for the content host.
func WithContentHost(ctx context.Context) context.Context {
	return context.WithValue(ctx, hostKey{}, true)
}

// WithSigned stores the user of a verified signed link; only the host rule calls it.
func WithSigned(ctx context.Context, uid int64) context.Context {
	return context.WithValue(ctx, signedKey{}, uid)
}

// SignedUser is the user of a verified signed link, 0 when none.
func SignedUser(ctx context.Context) int64 {
	uid, _ := ctx.Value(signedKey{}).(int64)
	return uid
}

// Inline reports whether an answer of user content may be shown in place (D6). The content host is the one the host
// rule marked, so a later rewrite of r.Host cannot make a main-host answer count as content host.
func Inline(r *http.Request) bool {
	return !On() || r.Context().Value(hostKey{}) != nil || slices.Contains(frameDestinations, r.Header.Get("Sec-Fetch-Dest"))
}

// WithRaw marks a content-host request whose routed path is the raw file route of a repository; only the host rule
// calls it (A-296).
func WithRaw(ctx context.Context) context.Context {
	return context.WithValue(ctx, rawKey{}, true)
}

// RawHTML reports whether the answer of the file name may be served as text/html (A-296, #3): only the raw file route
// of a repository that the host rule marked on the content host, only a name ending in .html, and only while the
// switch is on and the configured content host is valid. Attachments, media, render, wiki, the main host, a removed or
// invalid SLITHUB_CONTENT_HOST and the switch off all give false; the caller applies it to text content only.
func RawHTML(r *http.Request, name string) bool {
	ctx := r.Context()
	return ctx.Value(hostKey{}) != nil && ctx.Value(rawKey{}) != nil && strings.HasSuffix(strings.ToLower(name), ".html") &&
		On() && Host() != ""
}

// sandboxed reports whether a policy of h puts the document into an opaque origin.
func sandboxed(h http.Header) bool {
	found := false
	for _, policy := range h.Values("Content-Security-Policy") {
		for directive := range strings.SplitSeq(policy, ";") {
			fields := strings.Fields(strings.ToLower(directive))
			if len(fields) == 0 || fields[0] != "sandbox" {
				continue
			}
			if slices.Contains(fields, "allow-same-origin") {
				return false
			}
			found = true
		}
	}
	return found
}

// Sandbox sets SandboxPolicy unless h already sandboxes into an opaque origin; a PDF keeps its own policy (D8).
func Sandbox(h http.Header) {
	policy := strings.ToLower(strings.Join(h.Values("Content-Security-Policy"), ";"))
	pdf := strings.HasPrefix(h.Get("Content-Type"), "application/pdf")
	if strings.Contains(policy, "allow-same-origin") || (!sandboxed(h) && !pdf) {
		h.Set("Content-Security-Policy", SandboxPolicy)
	}
}

// RenderDisposition makes a render answer of the main host a download unless a page embeds it and the renderer
// sandboxes it (D7).
func RenderDisposition(r *http.Request, h http.Header, name string) {
	if !On() || r.Context().Value(hostKey{}) != nil || (Inline(r) && sandboxed(h)) {
		return
	}
	h.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
}

// URL moves a platform-made content link to the content host and signs it for a signed-in viewer (D4, D10, D11).
// Any other link, and every link while the switch is off, is returned unchanged. Of an absolute input only the path
// is kept: its host may come from the request.
func URL(ctx context.Context, link string) string {
	if !On() {
		return link
	}
	base := Base()
	u, err := url.Parse(link)
	if base == nil || err != nil {
		return link
	}
	escaped := u.EscapedPath()
	path := strings.TrimPrefix(escaped, setting.AppSubURL) // the path as the application receives it
	routed := path
	if p, _ := grouptree.Rewrite(path, ""); p != "" {
		routed = p
	}
	if !IsContentPath(routed) {
		return link
	}
	q := u.Query()
	if store := reqctx.GetRequestDataStore(ctx); store != nil {
		if uid, ok := store.GetData()["SignedUserID"].(int64); ok && uid > 0 {
			for k, v := range Sign(path, uid, time.Now()) {
				q[k] = v
			}
		}
	}
	out := base.Scheme + "://" + base.Host + escaped
	if len(q) > 0 {
		out += "?" + q.Encode()
	}
	return out
}
