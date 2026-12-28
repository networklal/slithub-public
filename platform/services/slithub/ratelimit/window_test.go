// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ratelimit

import (
	"net/http"
	"strconv"
	"testing"
	"time"

	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/services/contexttest"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fixed sets registry values, empties every S3 state and fixes the clock; it returns a clock advancer.
func fixed(t *testing.T, vals map[string]any) func(time.Duration) {
	t.Helper()
	var rows []registry.Value
	for k, v := range vals {
		rows = append(rows, registry.Value{ScopeKind: registry.ScopeInstance, Key: k, Value: v})
	}
	registry.Replace(rows)
	wmu.Lock()
	windows, wSweep, flights, blocks, lastBlock = map[string]map[string]*window{}, map[string]time.Time{}, map[string][]*flight{}, map[string]time.Time{}, time.Time{}
	wmu.Unlock()
	mu.Lock()
	buckets, lastSweep = map[Surface]map[string]*bucket{}, map[Surface]time.Time{}
	mu.Unlock()
	cur := time.Unix(1_800_000_000, 0)
	now = func() time.Time { return cur }
	t.Cleanup(func() { registry.Replace(nil); now = time.Now })
	return func(d time.Duration) { cur = cur.Add(d) }
}

func TestHitFixedWindow(t *testing.T) {
	advance := fixed(t, map[string]any{registry.KeyRatelimitSearchLimit: int64(3), registry.KeyRatelimitSearchWindow: int64(60)})
	for i := range 3 {
		u, err := Hit("search", "u:1")
		require.NoError(t, err)
		assert.Equal(t, int64(2-i), u.Remaining)
	}
	advance(10 * time.Second)
	u, err := Hit("search", "u:1")
	var re *RefusedError
	require.ErrorAs(t, err, &re)
	assert.Equal(t, "rate limit: rule ratelimit.search: too many requests", err.Error())
	assert.Equal(t, 50*time.Second, re.RetryAfter)
	assert.Zero(t, u.Remaining)
	advance(50 * time.Second)
	_, err = Hit("search", "u:1")
	require.NoError(t, err, "a new window starts")

	fixed(t, map[string]any{registry.KeyRatelimitSearchLimit: int64(0)})
	for range 10 {
		_, err := Hit("search", "u:1")
		require.NoError(t, err)
	}
	assert.Empty(t, windows["search"], "limit 0 creates no state")
}

func TestHitKeysSeparate(t *testing.T) {
	fixed(t, map[string]any{registry.KeyRatelimitSearchLimit: int64(1)})
	_, err := Hit("search", "u:1")
	require.NoError(t, err)
	_, err = Hit("search", "u:2")
	require.NoError(t, err)
	_, err = Hit("members", "u:1")
	require.NoError(t, err, "another action has its own counter")
	_, err = Hit("search", "u:1")
	require.Error(t, err)
}

func TestPeekDoesNotCount(t *testing.T) {
	fixed(t, map[string]any{registry.KeyRatelimitSearchLimit: int64(2)})
	for range 5 {
		u, on := Peek("search", "u:1")
		require.True(t, on)
		assert.Equal(t, int64(2), u.Remaining)
	}
	assert.Empty(t, windows["search"])
	fixed(t, map[string]any{registry.KeyRatelimitSearchLimit: int64(0)})
	_, on := Peek("search", "u:1")
	assert.False(t, on)
}

func TestConcurrency(t *testing.T) {
	advance := fixed(t, map[string]any{registry.KeyRatelimitConcurrentRequests: int64(2)})
	t0 := now()
	r1, err := acquire("u:1", t0)
	require.NoError(t, err)
	_, err = acquire("u:1", t0)
	require.NoError(t, err)
	_, err = acquire("u:1", t0)
	var re *RefusedError
	require.ErrorAs(t, err, &re)
	assert.Equal(t, time.Second, re.RetryAfter)
	assert.Contains(t, err.Error(), "rule ratelimit.concurrent_requests")
	_, err = acquire("u:2", t0)
	require.NoError(t, err, "another key")
	advance(time.Second)
	r1()
	r1() // release is idempotent
	_, err = acquire("u:1", now())
	require.NoError(t, err, "one slot is free after the release")
	_, err = acquire("u:1", now())
	require.Error(t, err)
	_, err = acquire("u:1", t0.Add(500*time.Millisecond))
	require.Error(t, err, "a request that arrived while the released one was still in flight counts it")
	advance(time.Minute)
	assert.Len(t, pruneFlights(flights["u:1"], now(), flightMemory()), 2, "ended flights are dropped after flightMemory")
	assert.Equal(t, 10*time.Second, flightMemory(), "registry default of ratelimit.flight_memory_seconds")
}

func TestSecondarySwitch(t *testing.T) {
	fixed(t, map[string]any{registry.KeyRatelimitSecondaryEnabled: false})
	assert.False(t, secondaryOn())
	assert.False(t, applies("content_create", true, false))
	assert.True(t, applies("issue_create", true, false))
	fixed(t, nil)
	assert.True(t, secondaryOn(), "on by default")
}

func TestBasicSignInBlock(t *testing.T) {
	advance := fixed(t, map[string]any{registry.KeyRatelimitAuthFailureLimit: int64(300), registry.KeyRatelimitAuthBlockSeconds: int64(900)})
	addr := "10.1.1.1:4000"
	for i := range 301 {
		name := "u" + strconv.Itoa(i)
		_ = CheckBasicSignIn(t.Context(), addr, name)
		NoteBasicSignInFailure(t.Context(), addr, name)
	}
	err := CheckBasicSignIn(t.Context(), addr, "fresh")
	var re *RefusedError
	require.ErrorAs(t, err, &re)
	assert.Equal(t, http.StatusForbidden, re.Status)
	assert.Equal(t, 900*time.Second, re.RetryAfter)
	assert.Contains(t, err.Error(), "rule ratelimit.auth_failure")
	require.NoError(t, CheckBasicSignIn(t.Context(), "10.1.1.2:4000", "fresh"), "another address")
	advance(901 * time.Second)
	require.NoError(t, CheckBasicSignIn(t.Context(), addr, "fresh"), "the block ends")

	fixed(t, map[string]any{registry.KeyRatelimitAuthFailureLimit: int64(3), registry.KeyRatelimitAuthAllowlist: "10.0.0.0/8"})
	for range 20 {
		require.NoError(t, CheckBasicSignIn(t.Context(), addr, "alice"), "allowlisted: no block, no signin bucket")
		NoteBasicSignInFailure(t.Context(), addr, "alice")
	}
	assert.True(t, Allowlisted("[10.2.3.4]:1"))
	assert.False(t, Allowlisted("192.168.1.1:1"))
}

func TestProtectedPost(t *testing.T) {
	fixed(t, map[string]any{registry.KeyRatelimitProtectedPostLimit: int64(2)})
	_, ok := protectedPath("/user/login")
	assert.True(t, ok)
	_, ok = protectedPath("/user/settings")
	assert.False(t, ok)
	for range 2 {
		require.NoError(t, hitProtected(t.Context(), "1.2.3.4:5", "/user/login"))
	}
	err := hitProtected(t.Context(), "1.2.3.4:5", "/user/login")
	require.ErrorContains(t, err, "rule ratelimit.protected_post")
	require.NoError(t, hitProtected(t.Context(), "1.2.3.4:5", "/user/sign_up"), "per path")
}

func TestHeadersLowestRemaining(t *testing.T) {
	h := http.Header{}
	setHeaders(h, []Usage{{}, {Rule: "ratelimit.a", Limit: 10, Remaining: 5, Used: 5, Reset: 1500 * time.Millisecond}, {Rule: "ratelimit.b", Limit: 30, Remaining: 2, Used: 28, Reset: 30 * time.Second}})
	assert.Equal(t, "ratelimit.b", h.Get("RateLimit-Name"))
	assert.Equal(t, "30", h.Get("RateLimit-Limit"))
	assert.Equal(t, "2", h.Get("RateLimit-Remaining"))
	assert.Equal(t, "28", h.Get("RateLimit-Observed"))
	assert.Equal(t, "30", h.Get("RateLimit-Reset"))
	h = http.Header{}
	setHeaders(h, []Usage{{}})
	assert.Empty(t, h, "no rule on: no headers")
}

func TestStatusSpendsNothing(t *testing.T) {
	fixed(t, map[string]any{registry.KeyRatelimitSearchLimit: int64(30), registry.KeyRatelimitAPIUserPerHour: int64(100)})
	doer := &user_model.User{ID: 7}
	_, err := Hit("search", "u:7")
	require.NoError(t, err)
	_, err = take(SurfaceAPIUserHourly, "u:7")
	require.NoError(t, err)
	for range 3 {
		ctx, _ := contexttest.MockAPIContext(t, "GET /api/v1/rate_limit")
		ctx.Doer = doer
		var found, hourlyFound bool
		for _, u := range Status(ctx) {
			if u.Rule == "ratelimit.search" {
				found = true
				assert.Equal(t, int64(29), u.Remaining)
			}
			if u.Rule == "ratelimit.api_user_hourly" { // S47b 4.2: an hourly surface is reported, nothing taken
				hourlyFound = true
				assert.Equal(t, int64(100), u.Limit)
				assert.Equal(t, int64(99), u.Remaining)
			}
			assert.NotEqual(t, "ratelimit.search_anon", u.Rule)
		}
		assert.True(t, found)
		assert.True(t, hourlyFound)
	}

	for range 99 {
		require.NoError(t, Take(SurfaceAPIUserHourly, "u:7"))
	}
	rejected := Rejected.WithLabelValues(string(SurfaceAPIUserHourly))
	before := testutil.ToFloat64(rejected)
	ctx, _ := contexttest.MockAPIContext(t, "GET /api/v1/rate_limit")
	ctx.Doer = doer
	var exhausted bool
	for _, u := range Status(ctx) {
		if u.Rule == "ratelimit.api_user_hourly" {
			exhausted = true
			assert.Zero(t, u.Remaining)
		}
	}
	assert.True(t, exhausted, "status reports the exhausted hourly bucket")
	assert.Equal(t, before, testutil.ToFloat64(rejected), "inspection adds no rejection")
	require.Error(t, Take(SurfaceAPIUserHourly, "u:7"))
	assert.Equal(t, before+1, testutil.ToFloat64(rejected), "enforcement records the rejection")
}

func TestBasicRefundSkipsAllowlisted(t *testing.T) {
	fixed(t, map[string]any{
		registry.KeyRatelimitSignInPerMinute: int64(1), registry.KeyRatelimitSignInBurst: int64(2),
		registry.KeyRatelimitAuthAllowlist: "10.1.1.0/24",
	})
	in := signInKey("10.1.1.5:1", "u")
	require.NoError(t, Take(SurfaceSignIn, in))
	RefundBasicSignIn("10.1.1.5:1", "u")
	require.NoError(t, Take(SurfaceSignIn, in))
	assert.Error(t, Take(SurfaceSignIn, in), "allowlisted: no token given back")

	out := signInKey("10.2.2.5:1", "u")
	require.NoError(t, CheckBasicSignIn(t.Context(), "10.2.2.5:1", "u"))
	RefundBasicSignIn("10.2.2.5:1", "u")
	require.NoError(t, Take(SurfaceSignIn, out))
	require.NoError(t, Take(SurfaceSignIn, out), "the refund left the bucket full")
	assert.Error(t, Take(SurfaceSignIn, out))
}
