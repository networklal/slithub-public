// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ratelimit

import (
	stdctx "context"
	"net/http"
	"strings"
	"time"

	"gitea.dev/modules/slithub/registry"
	"gitea.dev/services/context"

	"github.com/go-chi/chi/v5"
)

// adminLimitsPath and its subpaths are neither checked nor charged by the cost limits, so an administrator can always
// undo a limit set too small (contract X7 section 2, A-71).
const adminLimitsPath = "/api/v1/admin/limits"

// unmatchedRoute is the fixed endpoint key for a request with no route pattern (A-95).
const unmatchedRoute = "unmatched"

// routePattern is the chi route pattern of the request of ctx (A-95), or unmatchedRoute.
func routePattern(ctx *context.APIContext) string {
	if rc := chi.RouteContext(ctx); rc != nil {
		if p := rc.RoutePattern(); p != "" {
			return p
		}
	}
	return unmatchedRoute
}

// secondaryCost applies the two secondary cost limits of BR-PLANS-06-004 to an API request: server time per client
// (cpu_time) and points per client and route pattern (endpoint_points; a read costs one point, a write
// ratelimit.write_points). It returns nil or *RefusedError (X7-03).
func secondaryCost(ctx *context.APIContext, key string) error {
	pattern := routePattern(ctx)
	if pattern == adminLimitsPath || strings.HasPrefix(pattern, adminLimitsPath+"/") {
		return nil
	}
	u, cpuOn := Peek("cpu_time", key)
	if cpuOn && u.Remaining == 0 {
		Rejected.WithLabelValues("cpu_time").Inc()
		return &RefusedError{Surface: "cpu_time", RetryAfter: seconds(u.Reset)}
	}
	cost := int64(1) // the point is the unit (A-50)
	switch ctx.Req.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
	default:
		cost = registry.Int(registry.KeyRatelimitWritePoints, inst)
	}
	// shortcut: one window per client and route pattern; memory bounded by the route count (A-95)
	if _, _, _, err := hitN("endpoint_points", key+"|"+pattern, cost, true, true); err != nil {
		return err
	}
	if cpuOn {
		chargeCPU(ctx.Req.Context(), key)
	}
	return nil
}

// chargeCPU charges key the server time of the request of ctx, from its arrival to its end in whole milliseconds
// (at least 1), when ctx ends. arrived is read now: after cancellation the process is being removed from the
// process table and arrival would fall back to now (X7-03).
func chargeCPU(ctx stdctx.Context, key string) {
	arrived := arrival(ctx)
	stdctx.AfterFunc(ctx, func() {
		ms := max((now().Sub(arrived)+time.Millisecond-1)/time.Millisecond, 1)
		hitN("cpu_time", key, int64(ms), true, false)
	})
}
