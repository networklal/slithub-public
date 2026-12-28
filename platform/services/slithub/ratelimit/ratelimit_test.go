// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ratelimit

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"gitea.dev/modules/reqctx"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/web"
	"gitea.dev/services/contexttest"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// setup sets the limits of s, resets buckets and fixes the clock; it returns a clock advancer.
func setup(t *testing.T, s Surface, perMinute, burst int64) func(time.Duration) {
	t.Helper()
	k := keys[s]
	registry.Replace([]registry.Value{
		{ScopeKind: registry.ScopeInstance, Key: k[0], Value: perMinute},
		{ScopeKind: registry.ScopeInstance, Key: k[1], Value: burst},
	})
	mu.Lock()
	buckets = map[Surface]map[string]*bucket{}
	lastSweep = map[Surface]time.Time{}
	mu.Unlock()
	cur := time.Unix(1_800_000_000, 0)
	now = func() time.Time { return cur }
	t.Cleanup(func() { registry.Replace(nil); now = time.Now })
	return func(d time.Duration) { cur = cur.Add(d) }
}

func TestOffCreatesNoBucket(t *testing.T) {
	setup(t, SurfaceAPIAnon, 0, 5)
	for range 100 {
		require.NoError(t, Take(SurfaceAPIAnon, "a:1.2.3.4"))
	}
	assert.Empty(t, buckets[SurfaceAPIAnon])
}

func TestBurstAndRefill(t *testing.T) {
	advance := setup(t, SurfaceAPIAnon, 1, 5)
	before := testutil.ToFloat64(Rejected.WithLabelValues("api_anon"))
	for range 5 {
		require.NoError(t, Take(SurfaceAPIAnon, "a:1.2.3.4"))
	}
	err := Take(SurfaceAPIAnon, "a:1.2.3.4")
	var re *RefusedError
	require.ErrorAs(t, err, &re)
	assert.Greater(t, re.RetryAfter, time.Duration(0))
	assert.LessOrEqual(t, re.RetryAfter, time.Minute)
	assert.Equal(t, "rate limit: rule ratelimit.api_anon: too many requests", err.Error())
	assert.InDelta(t, before+1, testutil.ToFloat64(Rejected.WithLabelValues("api_anon")), 0)

	require.NoError(t, Take(SurfaceAPIAnon, "a:5.6.7.8"), "separate key, separate bucket")
	advance(time.Minute)
	require.NoError(t, Take(SurfaceAPIAnon, "a:1.2.3.4"))
	require.Error(t, Take(SurfaceAPIAnon, "a:1.2.3.4"))
}

func TestLowerBurstCapsBucket(t *testing.T) {
	setup(t, SurfaceAPIUser, 1, 5)
	require.NoError(t, Take(SurfaceAPIUser, "u:1")) // 4 left
	registry.Replace([]registry.Value{
		{ScopeKind: registry.ScopeInstance, Key: registry.KeyRatelimitAPIUserPerMinute, Value: int64(1)},
		{ScopeKind: registry.ScopeInstance, Key: registry.KeyRatelimitAPIUserBurst, Value: int64(2)},
	})
	require.NoError(t, Take(SurfaceAPIUser, "u:1"))
	require.NoError(t, Take(SurfaceAPIUser, "u:1"))
	require.Error(t, Take(SurfaceAPIUser, "u:1"))
}

// A raised burst gives an existing bucket the added room at once (BR-IAM-06-016 #1: a lockout test raises the
// sign-in burst after the user's first basic sign-in).
func TestRaisedBurstAddsRoom(t *testing.T) {
	setup(t, SurfaceSignIn, 1, 2)
	require.NoError(t, Take(SurfaceSignIn, "a:k")) // 1 left
	registry.Replace([]registry.Value{
		{ScopeKind: registry.ScopeInstance, Key: registry.KeyRatelimitSignInPerMinute, Value: int64(1)},
		{ScopeKind: registry.ScopeInstance, Key: registry.KeyRatelimitSignInBurst, Value: int64(5)},
	})
	for range 4 {
		require.NoError(t, Take(SurfaceSignIn, "a:k"))
	}
	require.Error(t, Take(SurfaceSignIn, "a:k"))
}

func TestCheckTakesNoToken(t *testing.T) {
	setup(t, SurfaceGit, 1, 1)
	for range 3 {
		require.NoError(t, Check(SurfaceGit, "u:1"))
	}
	require.NoError(t, Take(SurfaceGit, "u:1"))
	require.Error(t, Check(SurfaceGit, "u:1"))
}

func TestSignInFailures(t *testing.T) {
	setup(t, SurfaceSignIn, 1, 3)
	for _, name := range []string{"Alice", " alice ", "Alice"} {
		require.NoError(t, CheckSignIn("10.0.0.1:5000", name))
	}
	require.Error(t, CheckSignIn("10.0.0.1:6000", "ALICE"), "same address and name, other port")
	require.NoError(t, CheckSignIn("10.0.0.1:5000", "bob"))
	require.NoError(t, CheckSignIn("10.0.0.2:5000", "alice"))
}

// TestSignInCheckParallel: parallel attempts over the burst get exactly burst passes (X4-32, SEC-01).
func TestSignInCheckParallel(t *testing.T) {
	setup(t, SurfaceSignIn, 1, 10)
	var wg sync.WaitGroup
	errs := make(chan error, 50)
	for range 50 {
		wg.Go(func() { errs <- CheckSignIn("10.0.0.1:5000", "alice") })
	}
	wg.Wait()
	close(errs)
	passed := 0
	for err := range errs {
		if err == nil {
			passed++
		}
	}
	assert.Equal(t, 10, passed)
}

// TestSignInRefundOnSuccess: a token given back after a right password raises the bucket by one, up to burst (X4-32).
func TestSignInRefundOnSuccess(t *testing.T) {
	setup(t, SurfaceSignIn, 1, 3)
	RefundSignIn("10.0.0.1:5000", "alice") // no bucket: nothing
	mu.Lock()
	assert.Nil(t, buckets[SurfaceSignIn][signInKey("10.0.0.1:5000", "alice")])
	mu.Unlock()
	for range 3 {
		require.NoError(t, CheckSignIn("10.0.0.1:5000", "alice"))
	}
	require.Error(t, CheckSignIn("10.0.0.1:5000", "alice"))
	RefundSignIn("10.0.0.1:5000", "alice")
	require.NoError(t, CheckSignIn("10.0.0.1:5000", "alice"))
	require.Error(t, CheckSignIn("10.0.0.1:5000", "alice"))
	for range 5 {
		RefundSignIn("10.0.0.1:5000", "alice")
	}
	for range 3 {
		require.NoError(t, CheckSignIn("10.0.0.1:5000", "alice"))
	}
	require.Error(t, CheckSignIn("10.0.0.1:5000", "alice"), "refunds cap at burst")
}

// TestSignInBucketPerClient: two clients behind the tunnel get separate sign-in buckets (F7 test debt, X4-34).
func TestSignInBucketPerClient(t *testing.T) {
	setup(t, SurfaceSignIn, 1, 3)
	for range 3 {
		require.NoError(t, CheckSignIn("198.51.100.10:1", "u"))
	}
	require.Error(t, CheckSignIn("198.51.100.10:1", "u"))
	require.NoError(t, CheckSignIn("198.51.100.11:1", "u"))
}

func TestSweepDropsFullOnly(t *testing.T) {
	advance := setup(t, SurfaceWebAnon, 1, 5)
	require.NoError(t, Take(SurfaceWebAnon, "a:full"))
	for range 5 {
		require.NoError(t, Take(SurfaceWebAnon, "a:empty"))
	}
	advance(90 * time.Second) // a:full is full again, a:empty has 1.5 tokens
	require.NoError(t, Check(SurfaceWebAnon, "a:other"))
	assert.NotContains(t, buckets[SurfaceWebAnon], "a:full")
	assert.Contains(t, buckets[SurfaceWebAnon], "a:empty")
}

func TestClientKey(t *testing.T) {
	registry.Replace([]registry.Value{{ScopeKind: registry.ScopeInstance, Key: registry.KeyRatelimitIPv6PrefixLength, Value: int64(128)}})
	t.Cleanup(func() { registry.Replace(nil) })
	assert.Equal(t, "a:1.2.3.4", ClientKey(nil, "1.2.3.4:80"))
	assert.Equal(t, "a:::1", ClientKey(nil, "[::1]:80"))
	assert.Equal(t, "a:weird", ClientKey(nil, "weird"))
}

func TestRespondAPI(t *testing.T) {
	ctx, resp := contexttest.MockAPIContext(t, "GET /api/v1/version")
	assert.False(t, RespondAPI(ctx, errors.New("other")))
	assert.True(t, RespondAPI(ctx, &RefusedError{Surface: SurfaceAPIAnon, RetryAfter: 1500 * time.Millisecond}))
	assert.Equal(t, http.StatusTooManyRequests, resp.Code)
	assert.Equal(t, "2", resp.Header().Get("Retry-After"))
	assert.Contains(t, resp.Body.String(), "rule ratelimit.api_anon")
}

func TestMarkGitRunsBeforeAfterRouting(t *testing.T) {
	seen := map[string]bool{}
	r := web.NewRouter()
	r.AfterRouting(func(w http.ResponseWriter, req *http.Request) { seen[req.URL.Path] = isGit(req) })
	h := func(w http.ResponseWriter, req *http.Request) {}
	r.Get("/git", MarkGit(), h)
	r.Get("/page", h)
	for _, p := range []string{"/git", "/page"} {
		ctx, done := reqctx.NewRequestContext(t.Context(), "test")
		req := httptest.NewRequest(http.MethodGet, p, strings.NewReader("")).WithContext(ctx)
		r.ServeHTTP(httptest.NewRecorder(), req)
		done()
	}
	assert.True(t, seen["/git"])
	assert.False(t, seen["/page"])
}

func TestClientKeyIPv6Prefix(t *testing.T) {
	setup(t, SurfaceAPIAnon, 1, 1)
	a, b, other := "[2001:db8:1:2::5]:443", "[2001:db8:1:2:ffff::9]:80", "[2001:db8:1:3::5]:443"
	assert.Equal(t, "a:2001:db8:1:2::/64", ClientKey(nil, a))
	require.NoError(t, Take(SurfaceAPIAnon, ClientKey(nil, a)))
	require.Error(t, Take(SurfaceAPIAnon, ClientKey(nil, b)), "same /64, same bucket")
	require.NoError(t, Take(SurfaceAPIAnon, ClientKey(nil, other)), "another /64")
	assert.Equal(t, "a:198.51.100.7", ClientKey(nil, "198.51.100.7:1"), "IPv4 per address")

	registry.Replace([]registry.Value{
		{ScopeKind: registry.ScopeInstance, Key: registry.KeyRatelimitAPIAnonPerMinute, Value: int64(1)},
		{ScopeKind: registry.ScopeInstance, Key: registry.KeyRatelimitAPIAnonBurst, Value: int64(1)},
		{ScopeKind: registry.ScopeInstance, Key: registry.KeyRatelimitIPv6PrefixLength, Value: int64(128)},
	})
	assert.NotEqual(t, ClientKey(nil, a), ClientKey(nil, b), "128 bits separate them")
	require.NoError(t, Take(SurfaceAPIAnon, ClientKey(nil, b)))
}

func TestRateLimitStatusKeepsConcurrencyCap(t *testing.T) {
	fixed(t, map[string]any{
		registry.KeyRatelimitConcurrentRequests: int64(1),
		registry.KeyRatelimitAPIAnonPerMinute:   int64(1),
		registry.KeyRatelimitAPIAnonBurst:       int64(5),
	})
	ctx, resp := contexttest.MockAPIContext(t, "GET /api/v1/rate_limit")
	key := ClientKey(ctx.Doer, ctx.Req.RemoteAddr)
	release, err := acquire(key, now())
	require.NoError(t, err)
	APIMiddleware(ctx)
	assert.Equal(t, http.StatusTooManyRequests, resp.Code)
	assert.Contains(t, resp.Body.String(), "rule ratelimit.concurrent_requests")
	release()

	ctx, resp = contexttest.MockAPIContext(t, "GET /api/v1/rate_limit")
	APIMiddleware(ctx)
	assert.False(t, ctx.Written(), "no open flight: the status request passes")
	assert.Equal(t, http.StatusOK, resp.Code)
	assert.Empty(t, buckets[SurfaceAPIAnon], "the status request takes no token")
}

// TestHourlyPairsBesideMinutePairs: contract S47b Reading (c). Both buckets of a principal are taken, the headers report
// the one with the lower remaining, a refusal of the first leaves the second untouched, and an hourly value below 60
// still limits (a float rate).
func TestHourlyPairsBesideMinutePairs(t *testing.T) {
	const remote = "198.51.100.20:1"
	call := func() (*httptest.ResponseRecorder, string) {
		ctx, resp := contexttest.MockAPIContext(t, "GET /api/v1/version")
		ctx.Req.RemoteAddr = remote
		APIMiddleware(ctx)
		return resp, ClientKey(nil, remote)
	}

	advanceAnon := fixed(t, map[string]any{
		registry.KeyRatelimitAPIAnonPerMinute: int64(1), registry.KeyRatelimitAPIAnonBurst: int64(10),
		registry.KeyRatelimitAPIAnonPerHour: int64(3),
	})
	resp, key := call()
	assert.Equal(t, http.StatusOK, resp.Code)
	assert.InDelta(t, 9, buckets[SurfaceAPIAnon][key].tokens, 0.001, "the minute bucket is taken")
	assert.InDelta(t, 2, buckets[SurfaceAPIAnonHourly][key].tokens, 0.001, "the hourly bucket is taken")
	assert.Equal(t, "ratelimit.api_anon_hourly", resp.Header().Get("RateLimit-Name"), "the lower remaining")
	assert.Equal(t, "2", resp.Header().Get("RateLimit-Remaining"))
	assert.Equal(t, "3", resp.Header().Get("RateLimit-Limit"))
	call()
	call()
	resp, _ = call()
	assert.Equal(t, http.StatusTooManyRequests, resp.Code)
	assert.Contains(t, resp.Body.String(), "rule ratelimit.api_anon_hourly")
	assert.NotEmpty(t, resp.Header().Get("Retry-After"))
	retry, perr := strconv.Atoi(resp.Header().Get("Retry-After"))
	require.NoError(t, perr)
	advanceAnon(time.Duration(retry-1) * time.Second)
	resp, _ = call()
	assert.Equal(t, http.StatusTooManyRequests, resp.Code, "refused one second before the advertised time")
	advanceAnon(time.Second)
	resp, _ = call()
	assert.Equal(t, http.StatusOK, resp.Code, "allowed at the advertised time")

	fixed(t, map[string]any{
		registry.KeyRatelimitAPIAnonPerMinute: int64(1), registry.KeyRatelimitAPIAnonBurst: int64(1),
		registry.KeyRatelimitAPIAnonPerHour: int64(10),
	})
	resp, key = call()
	assert.Equal(t, http.StatusOK, resp.Code)
	resp, _ = call()
	assert.Equal(t, http.StatusTooManyRequests, resp.Code)
	assert.Contains(t, resp.Body.String(), "rule ratelimit.api_anon:")
	assert.InDelta(t, 9, buckets[SurfaceAPIAnonHourly][key].tokens, 0.001, "the hourly bucket is not taken after the minute refusal")

	advance := fixed(t, map[string]any{registry.KeyRatelimitAPIJobPerHour: int64(5)})
	for range 5 {
		require.NoError(t, Take(SurfaceAPIJob, "r:1"))
	}
	err := Take(SurfaceAPIJob, "r:1")
	var re *RefusedError
	require.ErrorAs(t, err, &re, "5 per hour refuses the sixth request inside the hour")
	assert.Equal(t, "rate limit: rule ratelimit.api_job: too many requests", err.Error())
	assert.Greater(t, re.RetryAfter, 11*time.Minute, "one token every 12 minutes")
	advance(11 * time.Minute)
	require.Error(t, Take(SurfaceAPIJob, "r:1"))
	advance(2 * time.Minute)
	require.NoError(t, Take(SurfaceAPIJob, "r:1"), "a token is back after 12 minutes")
}

// TestSweepKeepsInstallationBurst: contract S47b 4.1, the sweep refills an installation bucket with its own limit, not
// with the limit of the installation whose request runs the sweep.
func TestSweepKeepsInstallationBurst(t *testing.T) {
	advance := fixed(t, nil)
	for range 10 {
		_, err := useAt(SurfaceAPIInstallation, "i:1", true, 2, 120)
		require.NoError(t, err)
	}
	advance(61 * time.Second)
	_, err := useAt(SurfaceAPIInstallation, "i:2", true, 1, 60) // runs the sweep with a lower limit
	require.NoError(t, err)
	b := buckets[SurfaceAPIInstallation]["i:1"]
	require.NotNil(t, b, "not full under its own limit of 120: kept")
	assert.InDelta(t, 110+61*2.0/60, b.tokens, 0.001)
	assert.InDelta(t, 120, b.burst, 0)
}
