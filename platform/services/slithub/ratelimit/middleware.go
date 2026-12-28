// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ratelimit

import (
	"cmp"
	stdctx "context"
	"errors"
	"math"
	"net/http"
	"strconv"
	"strings"

	"gitea.dev/modules/reqctx"
	"gitea.dev/modules/slithub/grouptree"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/web/types"
	"gitea.dev/services/context"
)

type gitKey struct{}

// MarkGit marks a Git smart HTTP or LFS route; as a PreMiddlewareProvider it runs before AfterRouting (D3, H3).
func MarkGit() types.PreMiddlewareProvider {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if store := reqctx.GetRequestDataStore(req.Context()); store != nil {
				store.SetContextValue(gitKey{}, true)
			}
			next.ServeHTTP(w, req)
		})
	}
}

func isGit(req *http.Request) bool {
	store := reqctx.GetRequestDataStore(req.Context())
	return store != nil && store.GetContextValue(gitKey{}) == true
}

// IsGitRoute reports whether req is on a Git smart-HTTP or LFS route (S36 D5 as narrowed by X13 4.7).
func IsGitRoute(req *http.Request) bool { return isGit(req) } // slithub: BR-IAM-06-018

// WebMiddleware limits web and Git requests: concurrency, protected path, F7 surface, web catalog rows (D3, S3 4.1).
func WebMiddleware(ctx *context.Context) {
	key := ClientKey(ctx.Doer, ctx.Req.RemoteAddr)
	secondary := secondaryOn()
	if secondary {
		release, err := acquire(key, arrival(ctx.Req.Context()))
		if RespondWeb(ctx, err) {
			return
		}
		stdctx.AfterFunc(ctx.Req.Context(), release)
	}
	if ctx.Req.Method == http.MethodPost {
		if entry, ok := protectedPath(ctx.Req.URL.Path); ok && RespondWeb(ctx, hitProtected(ctx, ctx.Req.RemoteAddr, entry)) {
			return
		}
	}
	s := SurfaceWebAnon
	switch {
	case isGit(ctx.Req):
		s = SurfaceGit
	case ctx.Doer != nil:
		s = SurfaceWebUser
	}
	if RespondWeb(ctx, Take(s, key)) {
		return
	}
	path := ctx.Req.URL.Path
	if p, _ := grouptree.Rewrite(path, ""); p != "" {
		path = p // a subgroup path counts like the route it is served by
	}
	for _, a := range matches(routerWeb, ctx.Req.Method, path, ctx.Doer != nil, secondary) {
		k := key
		if a == "oauth_token" {
			k = "a:" + clientAddr(ctx.Req.RemoteAddr)
		}
		if _, err := Hit(a, k); RespondWeb(ctx, err) {
			return
		}
	}
}

// APIMiddleware limits API requests: status path exempt, concurrency, F7 surface, API catalog rows, then the
// RateLimit headers of the touched rule with the lowest remaining (D3, S3 D6, D7).
func APIMiddleware(ctx *context.APIContext) {
	status := ctx.Req.URL.Path == "/api/v1/rate_limit" // X4-16: the status path keeps the concurrency cap
	key := ClientKey(ctx.Doer, ctx.Req.RemoteAddr)
	secondary := secondaryOn()
	if secondary {
		release, err := acquire(key, arrival(ctx.Req.Context()))
		if RespondAPI(ctx, err) {
			return
		}
		stdctx.AfterFunc(ctx.Req.Context(), release)
	}
	if status {
		return
	}
	// the surfaces and key of the principal (S47b 4.2): each surface in order, the first refusal stops
	p := principalOf(ctx, ctx.Doer, ctx.Data, ctx.Req.RemoteAddr)
	var touched []Usage
	var err error
	for _, s := range p.surfaces {
		var u Usage
		u, err = takeP(p, s)
		touched = append(touched, u)
		if err != nil {
			break
		}
	}
	if err == nil {
		for _, a := range matches(routerAPI, ctx.Req.Method, ctx.Req.URL.Path, ctx.Doer != nil, secondary) {
			var u Usage
			u, err = Hit(a, key)
			touched = append(touched, u)
			if err != nil {
				break
			}
		}
	}
	if err == nil && largeRequest(ctx.Req, registry.Int(registry.KeyRatelimitLargeRequestBytes, inst)) { // BR-REPO-02-052
		var u Usage
		u, err = Hit("large_request", key)
		touched = append(touched, u)
	}
	if err == nil && secondary {
		err = secondaryCost(ctx, key) // X7-03: not in touched, the headers stay those of the primary rule
	}
	setHeaders(ctx.Resp.Header(), touched)
	RespondAPI(ctx, err)
}

// setHeaders writes the RateLimit headers of the rule that is on with the lowest remaining; none when no rule is on.
func setHeaders(h http.Header, touched []Usage) {
	var low *Usage
	for i := range touched {
		if u := &touched[i]; u.Rule != "" && (low == nil || u.Remaining < low.Remaining) {
			low = u
		}
	}
	if low == nil {
		return
	}
	h.Set("RateLimit-Limit", strconv.FormatInt(low.Limit, 10))
	h.Set("RateLimit-Remaining", strconv.FormatInt(low.Remaining, 10))
	h.Set("RateLimit-Observed", strconv.FormatInt(low.Used, 10))
	h.Set("RateLimit-Reset", strconv.FormatInt(int64(math.Ceil(low.Reset.Seconds())), 10))
	h.Set("RateLimit-Name", low.Rule)
}

// PackagesMiddleware limits the container registry (/v2/, dependency_proxy, per client key) and the package
// registry (/api/packages/{owner}/, package_registry, per address and owner) (D3, BR-PLANS-06-007).
func PackagesMiddleware(ctx *context.Context) {
	path := ctx.Req.URL.Path
	if dependencyProxyPattern.MatchString(path) {
		_, err := Hit("dependency_proxy", ClientKey(ctx.Doer, ctx.Req.RemoteAddr))
		RespondWeb(ctx, err)
		return
	}
	if m := packagePattern.FindStringSubmatch(path); m != nil {
		_, err := Hit("package_registry", "a:"+clientAddr(ctx.Req.RemoteAddr)+"|"+strings.ToLower(m[1]))
		RespondWeb(ctx, err)
	}
}

func refused(err error) *RefusedError {
	var re *RefusedError
	if errors.As(err, &re) {
		return re
	}
	return nil
}

// RespondWeb writes a plain-text 429 and returns true when err is a *RefusedError (D7).
func RespondWeb(ctx *context.Context, err error) bool {
	re := refused(err)
	if re == nil {
		return false
	}
	ctx.Resp.Header().Set("Retry-After", re.retryAfterHeader())
	ctx.HTTPError(cmp.Or(re.Status, http.StatusTooManyRequests), re.Error())
	return true
}

// RespondAPI writes a JSON 429 and returns true when err is a *RefusedError (D7).
func RespondAPI(ctx *context.APIContext, err error) bool {
	re := refused(err)
	if re == nil {
		return false
	}
	ctx.Resp.Header().Set("Retry-After", re.retryAfterHeader())
	ctx.APIError(cmp.Or(re.Status, http.StatusTooManyRequests), re.Error())
	return true
}

// RespondPrivate writes the refusal as a private user message (SSH clients show it) and returns true when err is a
// *RefusedError (S3 4.1, BR-PLANS-06-007).
func RespondPrivate(ctx *context.PrivateContext, err error) bool {
	re := refused(err)
	if re == nil {
		return false
	}
	ctx.PrivateUserErrorf(cmp.Or(re.Status, http.StatusTooManyRequests), "%s", re.Error())
	return true
}
