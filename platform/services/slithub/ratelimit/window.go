// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ratelimit

import (
	"context"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/process"
	"gitea.dev/modules/slithub/netaddr"
	"gitea.dev/modules/slithub/registry"
	"gitea.dev/services/audit"
	gitea_context "gitea.dev/services/context"
	slithub_audit "gitea.dev/services/slithub/audit"
)

// Audit actions of the address block and the protected-path throttle (S3 D13, BR-PLANS-06-008).
var (
	ActionAddressBlock    = audit_model.Define("address_block", "Blocked a client address after repeated failed authentication.")
	ActionAddressThrottle = audit_model.Define("address_throttle", "Throttled POST requests from a client address to a protected path.")
)

// Usage is one rule's state for a client key (S3 D6).
type Usage struct {
	Rule                   string // "ratelimit.<name>"; "" when the rule is off
	Limit, Remaining, Used int64
	Reset                  time.Duration // until the window ends (F7 bucket: until it is full)
	Window                 time.Duration // window length (F7 bucket: full-refill time)
}

// actionKeys maps an S3 action to its limit and window registry keys (S3 D2, section 3).
var actionKeys = map[string][2]string{
	"members":               {registry.KeyRatelimitMembersLimit, registry.KeyRatelimitMembersWindow},
	"search":                {registry.KeyRatelimitSearchLimit, registry.KeyRatelimitSearchWindow},
	"search_anon":           {registry.KeyRatelimitSearchAnonLimit, registry.KeyRatelimitSearchAnonWindow},
	"autocomplete":          {registry.KeyRatelimitAutocompleteLimit, registry.KeyRatelimitAutocompleteWindow},
	"autocomplete_anon":     {registry.KeyRatelimitAutocompleteAnonLimit, registry.KeyRatelimitAutocompleteAnonWindow},
	"issue_create":          {registry.KeyRatelimitIssueCreateLimit, registry.KeyRatelimitIssueCreateWindow},
	"repo_create":           {registry.KeyRatelimitRepoCreateLimit, registry.KeyRatelimitRepoCreateWindow},
	"group_create":          {registry.KeyRatelimitGroupCreateLimit, registry.KeyRatelimitGroupCreateWindow},
	"repo_import":           {registry.KeyRatelimitRepoImportLimit, registry.KeyRatelimitRepoImportWindow},
	"ssh":                   {registry.KeyRatelimitSSHLimit, registry.KeyRatelimitSSHWindow},
	"dependency_proxy":      {registry.KeyRatelimitDependencyProxyLimit, registry.KeyRatelimitDependencyProxyWindow},
	"package_registry":      {registry.KeyRatelimitPackageRegistryLimit, registry.KeyRatelimitPackageRegistryWindow},
	"content_create":        {registry.KeyRatelimitContentCreateLimit, registry.KeyRatelimitContentCreateWindow},
	"content_hour":          {registry.KeyRatelimitContentHourLimit, registry.KeyRatelimitContentHourWindow},
	"oauth_token":           {registry.KeyRatelimitOAuthTokenLimit, registry.KeyRatelimitOAuthTokenWindow},
	"protected_post":        {registry.KeyRatelimitProtectedPostLimit, registry.KeyRatelimitProtectedPostWindow},
	"auth_failure":          {registry.KeyRatelimitAuthFailureLimit, registry.KeyRatelimitAuthFailureWindow},
	"endpoint_points":       {registry.KeyRatelimitEndpointPointsLimit, registry.KeyRatelimitEndpointPointsWindow},
	"cpu_time":              {registry.KeyRatelimitCPUTimeLimit, registry.KeyRatelimitCPUTimeWindow},
	"audit_api":             {registry.KeyRatelimitAuditAPILimit, registry.KeyRatelimitAuditAPIWindow},
	"scim_api":              {registry.KeyRatelimitSCIMAPILimit, registry.KeyRatelimitSCIMAPIWindow},                         // S24 D9
	"large_request":         {registry.KeyRatelimitLargeRequestLimit, registry.KeyRatelimitLargeRequestWindow},               // BR-REPO-02-052
	"app_mint":              {registry.KeyRatelimitAppMintLimit, registry.KeyRatelimitAppMintWindow},                         // X13-29
	"app_mint_installation": {registry.KeyRatelimitAppMintInstallationLimit, registry.KeyRatelimitAppMintInstallationWindow}, // X13-29
}

var inst = registry.Scope{Kind: registry.ScopeInstance}

type window struct {
	start   time.Time
	count   int64
	refused bool // a refusal of this window was audited (D13)
}

// shortcut: in memory, one node; a shared store when there is more than one node.
var (
	wmu             sync.Mutex
	windows         = map[string]map[string]*window{} // action -> key -> window
	wSweep          = map[string]time.Time{}
	flights         = map[string][]*flight{} // client key -> admitted requests (D4)
	lastFlightSweep time.Time
	blocks          = map[string]time.Time{} // host -> end of block (D8)
	lastBlock       time.Time
)

func actionLimits(action string) (limit int64, win time.Duration) {
	k := actionKeys[action]
	return registry.Int(k[0], inst), time.Duration(registry.Int(k[1], inst)) * time.Second
}

// seconds rounds d up to whole seconds, at least 1 s (D1).
func seconds(d time.Duration) time.Duration {
	return max(time.Duration(math.Ceil(d.Seconds()))*time.Second, time.Second)
}

// sweepWindows drops ended windows of action at most once a minute (F7 D9 pattern). Caller holds wmu.
// shortcut: O(n) per minute, fine at pilot scale (AR-01).
func sweepWindows(action string, t time.Time, win time.Duration) {
	if t.Sub(wSweep[action]) < time.Minute {
		return
	}
	wSweep[action] = t
	for k, w := range windows[action] {
		if t.Sub(w.start) >= win {
			delete(windows[action], k)
		}
	}
}

// hit counts (count true) or reads one request of key on action. on is false when the limit is 0; first is true
// on the first refusal of a window (D13).
func hit(action, key string, count bool) (u Usage, on, first bool, err error) {
	return hitN(action, key, 1, count, true)
}

// hitN is hit with n units: with count false it reads; with count and refuse it refuses when the window would pass
// the limit, else adds n; with count and not refuse it adds n and never refuses, a charge (X7-03).
func hitN(action, key string, n int64, count, refuse bool) (u Usage, on, first bool, err error) {
	limit, win := actionLimits(action)
	if limit <= 0 {
		return Usage{}, false, false, nil
	}
	t := now()
	wmu.Lock()
	defer wmu.Unlock()
	sweepWindows(action, t, win)
	w := windows[action][key]
	if w == nil || t.Sub(w.start) >= win {
		w = &window{start: t}
		if count {
			if windows[action] == nil {
				windows[action] = map[string]*window{}
			}
			windows[action][key] = w
		}
	}
	reset := w.start.Add(win).Sub(t)
	u = Usage{Rule: "ratelimit." + action, Limit: limit, Used: min(w.count, limit), Remaining: max(limit-w.count, 0), Reset: reset, Window: win}
	if !count {
		return u, true, false, nil
	}
	if refuse && w.count+n > limit {
		first = !w.refused
		w.refused = true
		Rejected.WithLabelValues(action).Inc()
		return u, true, first, &RefusedError{Surface: Surface(action), RetryAfter: seconds(reset)}
	}
	w.count += n
	u.Used, u.Remaining = min(w.count, limit), max(limit-w.count, 0)
	return u, true, false, nil
}

// Hit counts one request of key on the fixed-window action; it returns *RefusedError on refusal (D1).
func Hit(action, key string) (Usage, error) {
	u, _, _, err := hit(action, key, true)
	return u, err
}

// Peek reads the usage of key on action without counting; false when the limit is 0 (D7).
func Peek(action, key string) (Usage, bool) {
	u, on, _, _ := hit(action, key, false)
	return u, on
}

func secondaryOn() bool {
	return registry.Resolve(registry.KeyRatelimitSecondaryEnabled, inst).Value.(bool)
}

// flight is one admitted request of a client key: from its arrival at the server to its end (zero while open).
type flight struct{ start, end time.Time }

// flightMemory is how long an ended flight is kept so that a request still authenticating when it ended is
// counted against it (registry ratelimit.flight_memory_seconds, R9). shortcut: a request whose authentication
// takes longer is undercounted.
func flightMemory() time.Duration {
	return time.Duration(registry.Int(registry.KeyRatelimitFlightMemorySeconds, inst)) * time.Second
}

// arrival is when the request process of ctx started (before authentication), else now.
// shortcut: scans the process list per request, fine at pilot scale (AR-01).
func arrival(ctx context.Context) time.Time {
	if pid := process.GetPID(ctx); pid != "" {
		procs, _ := process.GetManager().Processes(true, true)
		for _, p := range procs {
			if p.PID == pid {
				return p.Start
			}
		}
	}
	return now()
}

// acquire admits a request of key that arrived at arrived unless ratelimit.concurrent_requests of the key's requests
// were in flight at that moment (contract S3 4.2: "a request arriving while N of the same key are in flight");
// release ends it (D4). Off when the limit is 0. Counting from arrival keeps requests that queue in authentication.
func acquire(key string, arrived time.Time) (release func(), err error) {
	limit := registry.Int(registry.KeyRatelimitConcurrentRequests, inst)
	if limit <= 0 {
		return func() {}, nil
	}
	mem := flightMemory()
	t := now()
	wmu.Lock()
	defer wmu.Unlock()
	if t.Sub(lastFlightSweep) >= time.Minute {
		lastFlightSweep = t
		for k, list := range flights {
			if pruneFlights(list, t, mem) == nil {
				delete(flights, k)
			}
		}
	}
	list := pruneFlights(flights[key], t, mem)
	var n int64
	for _, f := range list {
		if !f.start.After(arrived) && (f.end.IsZero() || f.end.After(arrived)) {
			n++
		}
	}
	if n >= limit {
		flights[key] = list
		Rejected.WithLabelValues("concurrent_requests").Inc()
		return nil, &RefusedError{Surface: "concurrent_requests", RetryAfter: time.Second}
	}
	f := &flight{start: arrived}
	flights[key] = append(list, f)
	return sync.OnceFunc(func() {
		wmu.Lock()
		f.end = now()
		wmu.Unlock()
	}), nil
}

// pruneFlights drops flights that ended more than mem before t; nil when none is left. Caller holds wmu.
func pruneFlights(list []*flight, t time.Time, mem time.Duration) []*flight {
	var kept []*flight
	for _, f := range list {
		if f.end.IsZero() || t.Sub(f.end) <= mem {
			kept = append(kept, f)
		}
	}
	return kept
}

// Allowlisted reports whether the host of remoteAddr is inside ratelimit.auth_allowlist (D9).
func Allowlisted(remoteAddr string) bool {
	list := registry.Resolve(registry.KeyRatelimitAuthAllowlist, inst).Value.(string)
	if list == "" {
		return false
	}
	return netaddr.Contains(netaddr.ParsePrefixes(strings.Split(list, ",")), remoteAddr) // full address, not prefix
}

// blockedUntil is the end of the block of h, zero when h is not blocked. It drops ended blocks once a minute.
func blockedUntil(h string, t time.Time) time.Time {
	wmu.Lock()
	defer wmu.Unlock()
	if t.Sub(lastBlock) >= time.Minute {
		lastBlock = t
		for k, until := range blocks {
			if !t.Before(until) {
				delete(blocks, k)
			}
		}
	}
	if until := blocks[h]; t.Before(until) {
		return until
	}
	return time.Time{}
}

// noteFailure counts one failed basic sign-in of the address; the refused hit starts a block (D8).
func noteFailure(ctx context.Context, remoteAddr string) {
	h := clientAddr(remoteAddr)
	if _, _, _, err := hit("auth_failure", h, true); err == nil {
		return
	}
	t := now()
	until := t.Add(time.Duration(registry.Int(registry.KeyRatelimitAuthBlockSeconds, inst)) * time.Second)
	wmu.Lock()
	started := !t.Before(blocks[h])
	if started {
		blocks[h] = until
	}
	wmu.Unlock()
	if started {
		record(ctx, ActionAddressBlock, map[string]any{"rule": "ratelimit.auth_failure", "address": h, "until": until.UTC().Format(time.RFC3339)})
	}
}

// CheckBasicSignIn runs before an HTTP basic password check (D8): allowlisted addresses pass, blocked ones get 403,
// else F7's signin bucket decides and a refusal counts as a failure.
func CheckBasicSignIn(ctx context.Context, remoteAddr, username string) error {
	if Allowlisted(remoteAddr) {
		return nil
	}
	t := now()
	if until := blockedUntil(clientAddr(remoteAddr), t); !until.IsZero() {
		Rejected.WithLabelValues("auth_failure").Inc()
		return &RefusedError{Surface: "auth_failure", Status: http.StatusForbidden, RetryAfter: seconds(until.Sub(t))}
	}
	if err := CheckSignIn(remoteAddr, username); err != nil {
		noteFailure(ctx, remoteAddr)
		return err
	}
	return nil
}

// NoteBasicSignInFailure records a failed HTTP basic password sign-in (D8).
func NoteBasicSignInFailure(ctx context.Context, remoteAddr, username string) {
	if Allowlisted(remoteAddr) {
		return
	}
	noteFailure(ctx, remoteAddr)
}

// RefundBasicSignIn gives back the signin token of a correct HTTP basic password (X7-12). An allowlisted address
// took no token in CheckBasicSignIn, so it gets none back; for any other address CheckBasicSignIn returning nil
// means a token was taken. The only gap: the allowlist changes between the two calls of one request, which moves
// at most one token, capped at the signin burst, after a correct password.
func RefundBasicSignIn(remoteAddr, username string) {
	if Allowlisted(remoteAddr) {
		return
	}
	RefundSignIn(remoteAddr, username)
}

// HitSSH counts one SSH Git command of the user on owner/repo and verb (D3, BR-PLANS-06-007).
func HitSSH(userID int64, owner, repo, verb string) error {
	_, err := Hit("ssh", "u:"+strconv.FormatInt(userID, 10)+"|"+owner+"/"+repo+"|"+verb)
	return err
}

// hitProtected counts a POST to a protected path (D10); the first refusal of a window is audited (D13).
func hitProtected(ctx context.Context, remoteAddr, path string) error {
	if Allowlisted(remoteAddr) {
		return nil
	}
	h := clientAddr(remoteAddr)
	u, _, first, err := hit("protected_post", "a:"+h+"|"+path, true)
	if first {
		record(ctx, ActionAddressThrottle, map[string]any{"rule": "ratelimit.protected_post", "address": h, "path": path, "until": now().Add(u.Reset).UTC().Format(time.RFC3339)})
	}
	return err
}

// protectedPath answers the entry of ratelimit.protected_paths that path matches; an entry segment written {name}
// matches any one non-empty segment (X10-12), and the entry is the bucket key, so all its paths share one bucket.
func protectedPath(path string) (string, bool) {
	for item := range strings.SplitSeq(registry.Resolve(registry.KeyRatelimitProtectedPaths, inst).Value.(string), ",") {
		if item = strings.TrimSpace(item); item != "" && pathMatches(item, path) {
			return item, true
		}
	}
	return "", false
}

func pathMatches(entry, path string) bool {
	if entry == path {
		return true
	}
	if !strings.Contains(entry, "{") {
		return false
	}
	es, ps := strings.Split(entry, "/"), strings.Split(path, "/")
	if len(es) != len(ps) {
		return false
	}
	for i, e := range es {
		if strings.HasPrefix(e, "{") && strings.HasSuffix(e, "}") {
			if ps[i] == "" {
				return false
			}
		} else if e != ps[i] {
			return false
		}
	}
	return true
}

// record writes a system audit event; an error is logged and the refusal stands (D13).
func record(ctx context.Context, action audit_model.Action, after map[string]any) {
	if err := db.WithTx(ctx, func(ctx context.Context) error {
		return slithub_audit.RecordTx(ctx, user_model.NewGhostUser(), action, audit.ScopeSystem(), nil, after)
	}); err != nil {
		log.Error("ratelimit: audit %s: %v", action, err)
	}
}

// Status lists the caller's usage without counting (D7): every surface of its principal that is on (S47b 4.2) and
// every action that applies to API callers with a limit above 0, keyed by ClientKey as the middleware counts them.
func Status(ctx *gitea_context.APIContext) []Usage {
	doer := ctx.Doer
	key := ClientKey(doer, ctx.Req.RemoteAddr)
	p := principalOf(ctx, doer, ctx.Data, ctx.Req.RemoteAddr)
	var out []Usage
	for _, s := range p.surfaces {
		if u, _ := useP(p, s, false); u.Rule != "" {
			out = append(out, u)
		}
	}
	secondary := secondaryOn()
	for _, a := range apiActions(doer != nil, secondary) {
		if u, ok := Peek(a, key); ok {
			out = append(out, u)
		}
	}
	return out
}
