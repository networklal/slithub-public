// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package ratelimit is the in-process token-bucket limiter behind HTTP 429 (F7, BR-ADMIN-09-001).
package ratelimit

import (
	"math"
	"strconv"
	"strings"
	"sync"
	"time"

	user_model "gitea.dev/models/user"
	"gitea.dev/modules/slithub/netaddr"
	"gitea.dev/modules/slithub/registry"

	"github.com/prometheus/client_golang/prometheus"
)

// Surface is one kind of limited traffic (D2).
type Surface string

const (
	SurfaceWebAnon Surface = "web_anon"
	SurfaceWebUser Surface = "web_user"
	SurfaceAPIAnon Surface = "api_anon"
	SurfaceAPIUser Surface = "api_user"
	SurfaceGit     Surface = "git"
	SurfaceSignIn  Surface = "signin"

	// hourly API surfaces (contract S47b Reading (c)): a bucket of N tokens refilled at N per hour
	SurfaceAPIAnonHourly   Surface = "api_anon_hourly"
	SurfaceAPIUserHourly   Surface = "api_user_hourly"
	SurfaceAPIJob          Surface = "api_job"
	SurfaceAPIInstallation Surface = "api_installation" // its limit is per installation (Reading (f)), never read here
)

// keys maps a surface to its per_minute and burst registry keys (4.2).
var keys = map[Surface][2]string{
	SurfaceWebAnon: {registry.KeyRatelimitWebAnonPerMinute, registry.KeyRatelimitWebAnonBurst},
	SurfaceWebUser: {registry.KeyRatelimitWebUserPerMinute, registry.KeyRatelimitWebUserBurst},
	SurfaceAPIAnon: {registry.KeyRatelimitAPIAnonPerMinute, registry.KeyRatelimitAPIAnonBurst},
	SurfaceAPIUser: {registry.KeyRatelimitAPIUserPerMinute, registry.KeyRatelimitAPIUserBurst},
	SurfaceGit:     {registry.KeyRatelimitGitPerMinute, registry.KeyRatelimitGitBurst},
	SurfaceSignIn:  {registry.KeyRatelimitSignInPerMinute, registry.KeyRatelimitSignInBurst},
}

// hourly maps an hourly surface to its per_hour registry key (contract S47b 4.1).
var hourly = map[Surface]string{
	SurfaceAPIAnonHourly: registry.KeyRatelimitAPIAnonPerHour,
	SurfaceAPIUserHourly: registry.KeyRatelimitAPIUserPerHour,
	SurfaceAPIJob:        registry.KeyRatelimitAPIJobPerHour,
}

// RefusedError is returned when a client key has less than one token (D7), or by an S3 rule (S3 D5).
type RefusedError struct {
	Surface    Surface // an F7 surface, an S3 action, "concurrent_requests" or "auth_failure"
	RetryAfter time.Duration
	Status     int // 0 means 429 (S3 D5)
}

func (e *RefusedError) Error() string {
	return "rate limit: rule ratelimit." + string(e.Surface) + ": too many requests"
}

// retryAfterHeader is the Retry-After value in whole seconds, at least 1 (D7).
func (e *RefusedError) retryAfterHeader() string {
	return strconv.FormatInt(max(int64(math.Ceil(e.RetryAfter.Seconds())), 1), 10)
}

// Rejected counts refusals per surface (D10).
var Rejected = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "slithub_ratelimit_rejected_total",
	Help: "Requests refused with 429 by the slithub rate limiter.",
}, []string{"surface"})

func init() {
	prometheus.MustRegister(Rejected)
}

var now = time.Now // replaced in tests

type bucket struct {
	tokens float64
	last   time.Time
	burst  float64 // the burst at the last refill
}

// shortcut: one node, buckets are lost on restart; a shared store (Redis) when there is more than one node.
var (
	mu        sync.Mutex
	buckets   = map[Surface]map[string]*bucket{}
	lastSweep = map[Surface]time.Time{}
)

// limits reads the surface's limits from the registry on every call (D8).
func limits(s Surface) (perMinute, burst float64) {
	inst := registry.Scope{Kind: registry.ScopeInstance}
	if k, ok := hourly[s]; ok {
		// a float rate: below 60 per hour an integer division would give 0, which use reads as off
		perHour := float64(registry.Int(k, inst))
		return perHour / 60, perHour
	}
	k := keys[s]
	return float64(registry.Int(k[0], inst)), float64(registry.Int(k[1], inst))
}

// refill brings b up to date and caps it at burst; a missing bucket is full. A raised burst adds its increase to
// the bucket at once, as it would to a missing one, so raising it never leaves a client short (BR-IAM-06-016).
func refill(b *bucket, t time.Time, perMinute, burst float64) {
	if burst > b.burst {
		b.tokens += burst - b.burst
	}
	b.tokens = min(burst, b.tokens+t.Sub(b.last).Seconds()*perMinute/time.Minute.Seconds())
	b.last, b.burst = t, burst
}

// sweep drops full buckets at most once per minute per surface (D9). Caller holds mu.
// shortcut: O(n) sweep per minute, fine at pilot scale (AR-01).
func sweep(s Surface, t time.Time, perMinute, burst float64) {
	if t.Sub(lastSweep[s]) < time.Minute {
		return
	}
	lastSweep[s] = t
	for k, b := range buckets[s] {
		pm, bu := perMinute, burst
		if s == SurfaceAPIInstallation { // each installation has its own limit: the burst of its bucket (S47b 4.1)
			pm, bu = b.burst/60, b.burst
		}
		refill(b, t, pm, bu)
		if b.tokens >= bu {
			delete(buckets[s], k)
		}
	}
}

// use checks (and with take, takes) one token of key on s; the usage is zero when s is off (S3 D6).
func use(s Surface, key string, take bool) (Usage, error) {
	perMinute, burst := limits(s)
	return useAt(s, key, take, perMinute, burst)
}

// useAt is use with the limits given by the caller (S47b 4.1, A-300).
func useAt(s Surface, key string, take bool, perMinute, burst float64) (Usage, error) {
	if perMinute <= 0 {
		return Usage{}, nil
	}
	t := now()
	mu.Lock()
	sweep(s, t, perMinute, burst)
	m := buckets[s]
	if m == nil {
		m = map[string]*bucket{}
		buckets[s] = m
	}
	b := m[key]
	if b == nil {
		b = &bucket{tokens: burst, last: t, burst: burst}
	}
	refill(b, t, perMinute, burst)
	if b.tokens < 1 {
		m[key] = b
		u := bucketUsage(s, b.tokens, perMinute, burst)
		wait := time.Duration(math.Ceil((1-b.tokens)*time.Minute.Seconds()/perMinute)) * time.Second
		mu.Unlock()
		if take {
			Rejected.WithLabelValues(string(s)).Inc()
		}
		return u, &RefusedError{Surface: s, RetryAfter: max(wait, time.Second)}
	}
	if take {
		b.tokens--
		m[key] = b
	}
	u := bucketUsage(s, b.tokens, perMinute, burst)
	mu.Unlock()
	return u, nil
}

// bucketUsage is the S3 D6 view of a bucket: limit burst, remaining floor(tokens), reset until full.
func bucketUsage(s Surface, tokens, perMinute, burst float64) Usage {
	rem := int64(math.Floor(tokens))
	return Usage{
		Rule: "ratelimit." + string(s), Limit: int64(burst), Remaining: rem, Used: int64(burst) - rem,
		Reset:  time.Duration(math.Ceil((burst-tokens)*time.Minute.Seconds()/perMinute)) * time.Second,
		Window: time.Duration(math.Ceil(burst*time.Minute.Seconds()/perMinute)) * time.Second,
	}
}

// take is Take returning the bucket usage (S3 4.1).
func take(s Surface, key string) (Usage, error) { return use(s, key, true) }

// Take takes one token of key on s; it returns nil or *RefusedError (D1, D8).
func Take(s Surface, key string) error { _, err := use(s, key, true); return err }

// Check is Take without taking a token: it reports whether key on s has a token left (tests; sign-in takes with CheckSignIn, X4-32).
func Check(s Surface, key string) error { _, err := use(s, key, false); return err }

// clientAddr is the per-address part of every limiter key: an IPv4 address, an IPv6 prefix of
// ratelimit.ipv6_prefix_length bits, or a non-IP host (X4-31).
func clientAddr(remoteAddr string) string {
	inst := registry.Scope{Kind: registry.ScopeInstance}
	return netaddr.Prefix(remoteAddr, int(registry.Int(registry.KeyRatelimitIPv6PrefixLength, inst)))
}

// ClientKey is "d:<key id>" for a deploy token (BR-PLANS-06-007 Rule 2: counted per deploy token, contract S43b),
// "u:<id>" for another signed-in doer, else "a:<host>" (D2).
func ClientKey(doer *user_model.User, remoteAddr string) string {
	if keyID, ok := user_model.GetDeployKeyUserDeployKeyID(doer); ok {
		return "d:" + strconv.FormatInt(keyID, 10)
	}
	if doer != nil {
		return "u:" + strconv.FormatInt(doer.ID, 10)
	}
	return "a:" + clientAddr(remoteAddr)
}

func signInKey(remoteAddr, username string) string {
	return "a:" + clientAddr(remoteAddr) + "|" + strings.ToLower(strings.TrimSpace(username))
}

// give returns one token to an existing bucket of key on s, capped at burst; no bucket, nothing (X4-32).
func give(s Surface, key string) {
	perMinute, burst := limits(s)
	t := now()
	mu.Lock()
	defer mu.Unlock()
	if b := buckets[s][key]; b != nil {
		refill(b, t, perMinute, burst)
		b.tokens = min(burst, b.tokens+1)
	}
}

// CheckSignIn takes one sign-in token for the address and user name before the password check, or refuses with
// none left (D5); parallel attempts cannot pass on the same token (X4-32).
func CheckSignIn(remoteAddr, username string) error {
	return Take(SurfaceSignIn, signInKey(remoteAddr, username))
}

// RefundSignIn gives back the token CheckSignIn took when the password was right (X4-32).
func RefundSignIn(remoteAddr, username string) {
	give(SurfaceSignIn, signInKey(remoteAddr, username))
}
