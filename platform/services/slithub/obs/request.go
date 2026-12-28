// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package obs is the observability service of contract C5 4.5: request, push, job, webhook and import lines,
// audit events of logins, pushes and commands, the alert evaluation, the logs page and the support bundle.
package obs

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"
	"time"

	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/logfmt"
	"gitea.dev/modules/slithub/netaddr"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/web/middleware"
	"gitea.dev/services/context"
)

func instance() registry.Scope { return registry.Scope{Kind: registry.ScopeInstance} }

func limit(key string) int64 { return registry.Int(key, instance()) }

// classify names the stream of a request path: git smart HTTP, the REST and GraphQL API, or the web;
// other /api/ paths (probes) write no line (C5 4.1).
func classify(path string) string {
	p := strings.TrimPrefix(path, setting.AppSubURL)
	switch {
	case strings.HasSuffix(p, "/info/refs"), strings.HasSuffix(p, "/git-upload-pack"), strings.HasSuffix(p, "/git-receive-pack"):
		return "git"
	case p == "/api/v1" || strings.HasPrefix(p, "/api/v1/") || strings.HasPrefix(p, "/api/graphql"):
		return "api"
	case strings.HasPrefix(p, "/api/"):
		return ""
	}
	return "web"
}

// requestID takes the first [log] REQUEST_ID_HEADERS value of printable ASCII, cut to logs.request_id_max_bytes,
// else logs.request_id_random_bytes random bytes as hex (C5 D3).
func requestID(req *http.Request) string {
	maxLen := int(limit("logs.request_id_max_bytes"))
	for _, h := range setting.Log.RequestIDHeaders {
		v := req.Header.Get(h)
		if v == "" || strings.IndexFunc(v, func(r rune) bool { return r < ' ' || r > '~' }) >= 0 {
			continue
		}
		return v[:min(len(v), maxLen)]
	}
	b := make([]byte, limit("logs.request_id_random_bytes"))
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func statusClass(status int) string { return strconv.Itoa(status/100) + "xx" }

// RequestLog writes one line per request to slithub_web, slithub_api or slithub_git (hook 5): no header, query,
// body, form or cookie (D4); the request ID is echoed as X-Request-ID.
func RequestLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		stream := classify(req.URL.Path)
		if stream == "" {
			next.ServeHTTP(w, req)
			return
		}
		start := time.Now()
		id := requestID(req)
		w.Header().Set("X-Request-ID", id)
		resp := context.WrapResponseWriter(w)
		next.ServeHTTP(resp, req)
		status := resp.WrittenStatus()
		if status == 0 {
			status = http.StatusOK
		}
		RequestsTotal.WithLabelValues(stream, statusClass(status)).Inc()
		user := "-"
		if u, ok := middleware.GetContextData(req.Context())[middleware.ContextDataKeySignedUser].(*user_model.User); ok && u != nil {
			user = u.Name
		}
		f := logfmt.Fields{
			"request_id": id, "method": req.Method, "path": logPath(req.URL.Path), "status": status, "bytes": resp.WrittenSize(),
			"duration_ms": time.Since(start).Milliseconds(), "user": user, "remote": netaddr.Host(req.RemoteAddr),
		}
		if ua, n := req.UserAgent(), int(limit("logs.ua_max_bytes")); n > 0 {
			f["ua"] = ua[:min(len(ua), n)]
		}
		logfmt.Write("slithub_"+stream, log.INFO, f)
	})
}

// artifactLinkPrefix starts the signed artifact links of routers/web/web.go:297
// (/-/actions/artifacts/{artifact_id}/{expires}/{signature}/*); their signature never reaches the request log.
const artifactLinkPrefix = "/-/actions/artifacts/"

// logPath masks the signature segment of a signed artifact link (X10-17) and the token of an invitation link
// (X15-03); any other path is returned unchanged.
func logPath(p string) string {
	return logfmt.RedactPath(maskArtifact(p))
}

func maskArtifact(p string) string {
	rest, ok := strings.CutPrefix(strings.TrimPrefix(p, setting.AppSubURL), artifactLinkPrefix)
	if !ok {
		return p
	}
	parts := strings.SplitN(rest, "/", 4)
	if len(parts) < 3 {
		return p
	}
	parts[2] = "[redacted]"
	return p[:len(p)-len(rest)] + strings.Join(parts, "/")
}
