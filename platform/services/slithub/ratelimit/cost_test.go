// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ratelimit

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"gitea.dev/modules/slithub/registry"
	gitea_context "gitea.dev/services/context"
	"gitea.dev/services/contexttest"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func surfaceOf(t *testing.T, err error) Surface {
	t.Helper()
	var re *RefusedError
	require.ErrorAs(t, err, &re)
	return re.Surface
}

// withPattern mocks an API context for reqPath whose chi route pattern is pattern.
func withPattern(t *testing.T, reqPath, pattern string) *gitea_context.APIContext {
	ctx, _ := contexttest.MockAPIContext(t, reqPath)
	chi.RouteContext(ctx).RoutePatterns = []string{pattern}
	return ctx
}

func TestEndpointPoints(t *testing.T) {
	advance := fixed(t, map[string]any{
		registry.KeyRatelimitEndpointPointsLimit: int64(10), registry.KeyRatelimitEndpointPointsWindow: int64(60),
		registry.KeyRatelimitWritePoints: int64(5), registry.KeyRatelimitCPUTimeLimit: int64(0),
	})
	post := func() error {
		return secondaryCost(withPattern(t, "POST /api/v1/user/repos", "/api/v1/user/repos"), "u:1")
	}
	require.NoError(t, post())
	require.NoError(t, post())
	assert.Equal(t, Surface("endpoint_points"), surfaceOf(t, post()))
	get := withPattern(t, "GET /api/v1/user", "/api/v1/user")
	require.NoError(t, secondaryCost(get, "u:1"), "another path has its own points")
	advance(61 * time.Second)
	require.NoError(t, post())
}

func TestCPUTimeBudget(t *testing.T) {
	advance := fixed(t, map[string]any{
		registry.KeyRatelimitEndpointPointsLimit: int64(0),
		registry.KeyRatelimitCPUTimeLimit:        int64(1), registry.KeyRatelimitCPUTimeWindow: int64(60),
	})
	check := func() error {
		ctx, _ := contexttest.MockAPIContext(t, "GET /api/v1/user")
		// This test charges the budget explicitly. Test teardown must not charge a later fixture.
		ctx.Req = ctx.Req.WithContext(context.WithoutCancel(ctx.Req.Context()))
		return secondaryCost(ctx, "u:1")
	}
	require.NoError(t, check())
	hitN("cpu_time", "u:1", 2, true, false)
	err := check()
	var re *RefusedError
	require.ErrorAs(t, err, &re)
	assert.Equal(t, Surface("cpu_time"), re.Surface)
	assert.LessOrEqual(t, re.RetryAfter, 60*time.Second)
	advance(61 * time.Second)
	require.NoError(t, check())
}

func TestCPUTimeChargedFromArrival(t *testing.T) {
	advance := fixed(t, map[string]any{registry.KeyRatelimitCPUTimeLimit: int64(1000000), registry.KeyRatelimitCPUTimeWindow: int64(60)})
	ctx, cancel := context.WithCancel(t.Context())
	key := t.Name()
	chargeCPU(ctx, key)
	advance(250 * time.Millisecond) // a handler that takes 250 ms
	cancel()
	require.Eventually(t, func() bool { u, _ := Peek("cpu_time", key); return u.Used > 0 }, 5*time.Second, 10*time.Millisecond)
	u, _ := Peek("cpu_time", key)
	assert.GreaterOrEqual(t, u.Used, int64(250))
}

func TestSecondaryCostOff(t *testing.T) {
	fixed(t, map[string]any{
		registry.KeyRatelimitSecondaryEnabled:    false,
		registry.KeyRatelimitEndpointPointsLimit: int64(1),
		registry.KeyRatelimitCPUTimeLimit:        int64(1),
	})
	hitN("cpu_time", "a:1.2.3.4", 5, true, false)
	for range 3 {
		ctx, resp := contexttest.MockAPIContext(t, "GET /api/v1/version")
		ctx.Req.RemoteAddr = "1.2.3.4:5"
		APIMiddleware(ctx)
		assert.NotEqual(t, http.StatusTooManyRequests, resp.Code)
	}
}

func TestSecondaryCostAdminLimitsExempt(t *testing.T) {
	fixed(t, map[string]any{
		registry.KeyRatelimitEndpointPointsLimit: int64(1),
		registry.KeyRatelimitCPUTimeLimit:        int64(1),
	})
	hitN("cpu_time", "u:1", 5, true, false)
	for _, p := range []string{"/api/v1/admin/limits", "/api/v1/admin/limits/ratelimit.cpu_time_limit"} {
		for range 3 {
			require.NoError(t, secondaryCost(withPattern(t, "PUT "+p, p), "u:1"), p)
		}
		u, _ := Peek("endpoint_points", "u:1|"+p)
		assert.Zero(t, u.Used, p)
	}
	u, _ := Peek("cpu_time", "u:1")
	assert.EqualValues(t, 1, u.Used, "no charge beyond the earlier one (clamped at the limit)")
}

func TestEndpointPointsCaseVariantSameBudget(t *testing.T) {
	fixed(t, map[string]any{
		registry.KeyRatelimitEndpointPointsLimit: int64(3), registry.KeyRatelimitEndpointPointsWindow: int64(60),
		registry.KeyRatelimitWritePoints: int64(5), registry.KeyRatelimitCPUTimeLimit: int64(0),
	})
	var got error
	h := func(w http.ResponseWriter, req *http.Request) {
		ctx, _ := contexttest.MockAPIContext(t, "GET "+req.URL.Path)
		chi.RouteContext(ctx).RoutePatterns = append([]string(nil), chi.RouteContext(req.Context()).RoutePatterns...)
		got = secondaryCost(ctx, "u:1")
	}
	r := chi.NewRouter()
	r.Get("/api/v1/repos/{username}/{reponame}", h)
	r.Get("/api/v1/user", h)
	serve := func(path string) error {
		got = nil
		r.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, path, nil))
		return got
	}
	for _, p := range []string{"/api/v1/repos/alice/proj", "/api/v1/repos/Alice/PROJ", "/api/v1/repos/%61lice/proj"} {
		require.NoError(t, serve(p), p)
	}
	assert.Equal(t, Surface("endpoint_points"), surfaceOf(t, serve("/api/v1/repos/ALICE/proj")))
	require.NoError(t, serve("/api/v1/user"), "another route pattern has its own points")

	// requests with no route pattern share one window
	fixed(t, map[string]any{registry.KeyRatelimitEndpointPointsLimit: int64(1), registry.KeyRatelimitCPUTimeLimit: int64(0)})
	a, _ := contexttest.MockAPIContext(t, "GET /api/v1/one")
	b, _ := contexttest.MockAPIContext(t, "GET /api/v1/two")
	require.NoError(t, secondaryCost(a, "u:2"))
	assert.Equal(t, Surface("endpoint_points"), surfaceOf(t, secondaryCost(b, "u:2")))
}
