// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package isolation is the content host: the rule of what it serves and the signed links that open private content
// there (BR-ADMIN-08-011, contract S50).
package isolation

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"gitea.dev/modules/setting"
	"gitea.dev/modules/slithub/contenthost"

	"github.com/go-chi/chi/v5"
)

func routePath(req *http.Request) string {
	if c := chi.RouteContext(req.Context()); c != nil && c.RoutePath != "" {
		return c.RoutePath
	}
	return req.URL.EscapedPath()
}

type signedQueryKey struct{}

// cutQuery removes the pairs of a raw query whose unescaped name drop accepts, and reports them with their unescaped
// values. The other pairs keep their bytes.
func cutQuery(raw string, drop func(name string) bool) (kept string, cut url.Values) {
	cut = url.Values{}
	var keep []string
	for pair := range strings.SplitSeq(raw, "&") {
		k, v, _ := strings.Cut(pair, "=")
		if d, err := url.QueryUnescape(k); err == nil {
			k = d
		}
		if !drop(k) {
			keep = append(keep, pair)
			continue
		}
		if d, err := url.QueryUnescape(v); err == nil {
			v = d
		}
		cut.Add(k, v)
	}
	return strings.Join(keep, "&"), cut
}

func isSignatureName(name string) bool {
	return name == contenthost.ParamUser || name == contenthost.ParamExpires || name == contenthost.ParamSignature
}

// setQuery replaces the query of the request in the URL and in RequestURI; the path bytes stay.
func setQuery(req *http.Request, raw string) {
	req.URL.RawQuery = raw
	req.URL.ForceQuery = false
	uri, _, _ := strings.Cut(req.RequestURI, "?")
	if raw != "" {
		uri += "?" + raw
	}
	req.RequestURI = uri
}

// TakeSignature removes the signed-link parameters from the request on every host, before the group tree copies the
// query into the address of a moved group and before any logger reads it (D9a). Only the host rule reads the removed
// values. A Referer whose query holds one of them loses its whole query, because the access log prints that header.
// A request without any of the names passes unchanged.
func TakeSignature(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		referers := req.Header["Referer"]
		for i, v := range referers {
			if head, query, ok := strings.Cut(v, "?"); ok {
				if _, cut := cutQuery(query, isSignatureName); len(cut) > 0 {
					referers[i] = head
				}
			}
		}
		if kept, cut := cutQuery(req.URL.RawQuery, isSignatureName); len(cut) > 0 {
			setQuery(req, kept)
			req = req.WithContext(context.WithValue(req.Context(), signedQueryKey{}, cut))
		}
		next.ServeHTTP(w, req)
	})
}

// isForeignCredential names the query parameters that the content host never passes on: a token would sign somebody
// in (D8), and go-get is answered with a 200 page before the sign-in and permission checks (D23).
func isForeignCredential(name string) bool {
	return name == "token" || name == "access_token" || name == "go-get"
}

// dropCredentials removes everything a sign-in method reads from the headers (D8), and the header that turns a
// redirect or an error into a 200 answer (D23).
func dropCredentials(h http.Header) {
	h.Del("Authorization")
	h.Del("PRIVATE-TOKEN")
	dropSession(h)
}

// dropSession removes what both hosts never accept: the session cookie, the proxy sign-in headers and the header that
// turns an error into a 200 answer. The registry host keeps the token headers (contract S50b D6).
func dropSession(h http.Header) {
	h.Del("Cookie")
	h.Del("X-Gitea-Fetch-Action")
	for _, name := range []string{setting.ReverseProxyAuthUser, setting.ReverseProxyAuthEmail, setting.ReverseProxyAuthFullName} {
		if name != "" {
			h.Del(name)
		}
	}
}

// HostRule limits the content host to the content paths, signs nobody in but the user of a signed link, and makes
// every answer of it sandboxed and free of cookies. It also separates the registry host (contract S50b). Other requests
// pass unchanged.
func HostRule(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if contenthost.IsRegistryHost(req) {
			serveRegistry(w, req, next)
			return
		}
		if !contenthost.IsContentHost(req) {
			if contenthost.RegistryActive() && contenthost.IsRegistryPath(registryRoutePath(req)) {
				refuseRegistryPath(w)
				return
			}
			next.ServeHTTP(w, req)
			return
		}
		signed, _ := req.Context().Value(signedQueryKey{}).(url.Values)
		if kept, cut := cutQuery(req.URL.RawQuery, isForeignCredential); len(cut) > 0 {
			setQuery(req, kept)
		}
		dropCredentials(req.Header)
		req = req.WithContext(contenthost.WithContentHost(req.Context()))
		a := &answer{ResponseWriter: w, req: req}
		if req.Method != http.MethodGet && req.Method != http.MethodHead {
			http.Error(a, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}
		if !contenthost.IsContentPath(routePath(req)) {
			http.Error(a, http.StatusText(http.StatusNotFound), http.StatusNotFound)
			return
		}
		a.content = true
		s := strings.Split(strings.Trim(routePath(req), "/"), "/")
		a.attachment = isAttachmentPath(s)
		// the raw file route of a repository, read from the routed path after the group-tree rewrite: the only answer
		// whose .html text may be served as text/html (A-296); attachments, media, render and wiki stay text/plain
		if len(s) > 3 && s[2] == "raw" {
			req = req.WithContext(contenthost.WithRaw(req.Context()))
			a.req = req
		}
		if len(signed) > 0 {
			uid, err := contenthost.Verify(req.URL.EscapedPath(), signed, time.Now())
			if err != nil {
				http.Error(a, http.StatusText(http.StatusNotFound), http.StatusNotFound)
				return
			}
			req = req.WithContext(contenthost.WithSigned(req.Context(), uid))
			a.req = req
		}
		next.ServeHTTP(a, req)
		if !a.wrote {
			a.WriteHeader(http.StatusOK) // net/http would send the header past this writer
		}
	})
}

// answer is the writer of the content host.
type answer struct {
	http.ResponseWriter
	req     *http.Request
	content bool // the request is for a content path: its refusals are replaced
	// attachment: an attachment path answers only what servable accepts, else the fixed 404 (D19, D20)
	attachment bool
	wrote      bool
	drop       bool // the body of a replaced answer
}

// signInRedirect: a redirect to a page under /user/ (sign-in, password change) is a refusal like 401.
func signInRedirect(code int, location string) bool {
	if code < http.StatusMultipleChoices || code >= http.StatusBadRequest {
		return false
	}
	u, err := url.Parse(location)
	return err == nil && strings.HasPrefix(strings.TrimPrefix(u.Path, setting.AppSubURL), "/user/")
}

// hostOf is the host of u in lower case, without the default port of its scheme.
func hostOf(u *url.URL) string {
	host, port := strings.ToLower(u.Hostname()), u.Port()
	if port == "" || (u.Scheme == "http" && port == "80") || (u.Scheme == "https" && port == "443") {
		return host
	}
	return net.JoinHostPort(host, port)
}

// servable reports whether an attachment path may answer with code and h (D20): a served attachment, the few answers
// that say nothing about the object, the HTTPS redirect of the content host and, with SERVE_DIRECT, the storage. A
// positive list, so that a refusal added later is concealed without a change here.
func servable(code int, h http.Header) bool {
	switch code {
	case http.StatusOK, http.StatusPartialContent:
		return h.Get("Content-Disposition") != "" // a served attachment always has one, a platform page does not
	case http.StatusNotModified, http.StatusRequestedRangeNotSatisfiable, http.StatusTooManyRequests,
		http.StatusServiceUnavailable:
		return true
	}
	if code < http.StatusMultipleChoices || code >= http.StatusBadRequest {
		return false
	}
	to, err := url.Parse(h.Get("Location"))
	if err != nil || to.Host == "" || (to.Scheme != "http" && to.Scheme != "https") {
		return false
	}
	if base := contenthost.Base(); base != nil && to.Scheme == "https" && hostOf(to) == hostOf(base) {
		return true
	}
	app, err := url.Parse(setting.AppURL)
	return err == nil && setting.Attachment.Storage.ServeDirect() && hostOf(to) != hostOf(app)
}

const concealedBody = "Not Found\n"

// conceal writes the one answer of every refused attachment (D19). Only headers that depend on the request and not on
// the object stay.
func (a *answer) conceal() {
	h := a.Header()
	for name := range h {
		if name != "Strict-Transport-Security" && name != "X-Request-Id" && !strings.HasPrefix(name, "Ratelimit-") {
			delete(h, name)
		}
	}
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", contenthost.SandboxPolicy)
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "private, no-store")
	h.Set("Content-Length", strconv.Itoa(len(concealedBody)))
	a.drop = true
	a.ResponseWriter.WriteHeader(http.StatusNotFound)
	if a.req.Method != http.MethodHead {
		_, _ = a.ResponseWriter.Write([]byte(concealedBody))
	}
}

func (a *answer) WriteHeader(code int) {
	if a.wrote {
		return
	}
	if code < http.StatusOK {
		// an informational answer (1xx) would send the handler's headers, Set-Cookie included, before the policy
		// below runs: the content host sends none (D8, D20, A-295); the final answer still goes through the policy
		return
	}
	a.wrote = true
	h := a.Header()
	if a.attachment && !servable(code, h) {
		a.conceal()
		return
	}
	h.Del("Set-Cookie")
	h.Set("Referrer-Policy", "no-referrer")
	refused := !a.attachment && (code == http.StatusUnauthorized || code == http.StatusForbidden || code == http.StatusNotFound ||
		signInRedirect(code, h.Get("Location")))
	if a.content && refused {
		h.Del("WWW-Authenticate")
		if to, ok := SourcePage(a.req); ok {
			a.drop = true
			h.Del("Content-Length")
			h.Del("Content-Type")
			h.Del("Content-Disposition")
			h.Set("Location", to)
			code = http.StatusFound
		} else if code != http.StatusNotFound {
			a.drop = true
			h.Del("Content-Length")
			h.Del("Location")
			code = http.StatusNotFound
		}
	}
	contenthost.Sandbox(h)
	a.ResponseWriter.WriteHeader(code)
}

func (a *answer) Write(p []byte) (int, error) {
	if !a.wrote {
		a.WriteHeader(http.StatusOK)
	}
	if a.drop {
		return len(p), nil
	}
	return a.ResponseWriter.Write(p)
}

// Flush sends the header through WriteHeader first, so a flush cannot skip it.
func (a *answer) Flush() {
	if !a.wrote {
		a.WriteHeader(http.StatusOK)
	}
	_ = http.NewResponseController(a.ResponseWriter).Flush()
}

func (a *answer) Unwrap() http.ResponseWriter { return a.ResponseWriter }
