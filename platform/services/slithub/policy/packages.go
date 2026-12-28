// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package policy

import (
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	policy_model "gitea.dev/models/slithub/policy"
	"gitea.dev/modules/egress"
	"gitea.dev/modules/log"
	slithub_egress "gitea.dev/modules/slithub/egress"
	"gitea.dev/modules/slithub/registry"
	gitea_context "gitea.dev/services/context"
)

// forwardKeys are the switch and upstream entries of each format; maven forwarding is instance-only (D12).
var forwardKeys = map[string][2]string{
	"npm":   {registry.KeyPackagesNpmForwarding, registry.KeyPackagesNpmUpstream},
	"pypi":  {registry.KeyPackagesPypiForwarding, registry.KeyPackagesPypiUpstream},
	"maven": {registry.KeyPackagesMavenForwarding, registry.KeyPackagesMavenUpstream},
}

// ForwardPackage answers a request for a package missing from the registry with the same path fetched from the
// format's upstream, through the egress helper (destination packages); true when it wrote a 200 answer. While
// forwarding is off it makes no outbound call, and any upstream failure keeps the caller's 404 (BR-ADMIN-03-029).
func ForwardPackage(ctx *gitea_context.Context, format, path string) bool {
	keys, ok := forwardKeys[format]
	if !ok {
		return false
	}
	s := instance()
	if format != "maven" {
		s = policy_model.OwnerScope(ctx.Package.Owner.ID)
	}
	if !registry.Bool(keys[0], s) || dotSegment(path) {
		return false
	}
	upstream := strings.TrimRight(registry.String(keys[1], instance()), "/")
	client := &http.Client{
		Timeout:   time.Duration(registry.Int(registry.KeyPackagesForwardTimeoutSecs, instance())) * time.Second,
		Transport: egress.NewSecurityPolicy("packages", slithub_egress.DestPackages).NewHTTPTransport(),
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, upstream+"/"+strings.TrimLeft(path, "/"), nil)
	if err != nil {
		return false
	}
	resp, err := client.Do(req)
	if err != nil {
		log.Warn("slithub package forwarding (%s): %v", format, err)
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	maxBytes := registry.Int(registry.KeyPackagesForwardMaxBytes, instance())
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		log.Warn("slithub package forwarding (%s): read: %v", format, err)
		return false
	}
	if int64(len(body)) > maxBytes {
		log.Warn("slithub package forwarding (%s): upstream answer over %d bytes (rule %s)", format, maxBytes, registry.KeyPackagesForwardMaxBytes)
		return false
	}
	ct, sandbox := forwardContentType(format, resp.Header.Get("Content-Type"))
	ctx.Resp.Header().Set("Content-Type", ct)
	if sandbox {
		ctx.Resp.Header().Set("Content-Security-Policy", "sandbox") // no script of the upstream runs on the platform origin (X4-30)
	}
	ctx.Resp.Header().Set("X-Content-Type-Options", "nosniff") // upstream bytes on the platform origin (SEC-40)
	ctx.Resp.WriteHeader(http.StatusOK)
	_, _ = ctx.Resp.Write(body)
	return true
}

// forwardTypes are the media types a forwarded answer may keep, per format (X4-30); any other is octet-stream.
var forwardTypes = map[string][]string{
	"npm":   {"application/json", "application/vnd.npm.install-v1+json", "application/octet-stream"},
	"pypi":  {"text/html", "application/vnd.pypi.simple.v1+json", "application/vnd.pypi.simple.v1+html", "application/octet-stream", "application/zip", "application/gzip", "application/x-gzip", "application/x-tar"},
	"maven": {"application/xml", "text/xml", "application/java-archive", "application/octet-stream", "text/plain"},
}

// forwardContentType is the Content-Type of a forwarded answer: the upstream media type (lower case, parameters
// kept) when the format allows it, else application/octet-stream; sandbox is true for an allowed HTML or XML type
// (X8-16: application/xml, text/xml, any +xml), so the answer stays inline for Maven clients.
func forwardContentType(format, upstream string) (ct string, sandbox bool) {
	mt, params, err := mime.ParseMediaType(upstream)
	if err != nil || !slices.Contains(forwardTypes[format], mt) {
		return "application/octet-stream", false
	}
	xml := mt == "application/xml" || mt == "text/xml" || strings.HasSuffix(mt, "+xml")
	return mime.FormatMediaType(mt, params), xml || mt == "text/html" || mt == "application/vnd.pypi.simple.v1+html"
}

// dotSegment reports whether path has a "." or ".." segment at any URL-decoding stage, or an invalid escape; such a
// path is never forwarded, so the upstream gets only the path the client named (x3 review fix, X4-21).
func dotSegment(p string) bool {
	for {
		for seg := range strings.SplitSeq(strings.ReplaceAll(p, "\\", "/"), "/") {
			if seg == "." || seg == ".." {
				return true
			}
		}
		u, err := url.PathUnescape(p)
		if err != nil {
			return true
		}
		if u == p {
			return false
		}
		p = u
	}
}
