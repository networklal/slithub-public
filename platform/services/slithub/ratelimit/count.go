// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package ratelimit

import (
	"cmp"
	stdctx "context"
	"net/http"
	"strconv"

	"gitea.dev/modules/slithub/limit"
	"gitea.dev/services/context"
)

// The creation actions are counted in the service functions that create (A-40, contract X4 Reading b): every
// surface (REST, web, GraphQL) reaches the same count.
func init() { limit.SetCounter(countCreate) }

// countCreate counts one creation of userID on each action that applies (D4 switch) and returns the first refusal.
// On a REST request it merges the usages into the RateLimit headers (lowest remaining wins, S3 D6).
func countCreate(ctx stdctx.Context, userID int64, actions ...string) error {
	key := "u:" + strconv.FormatInt(userID, 10)
	secondary := secondaryOn()
	var touched []Usage
	var err error
	for _, a := range actions {
		if !applies(a, true, secondary) {
			continue
		}
		var u Usage
		u, err = Hit(a, key)
		touched = append(touched, u)
		if err != nil {
			break
		}
	}
	if api, ok := ctx.(*context.APIContext); ok {
		mergeHeaders(api.Resp.Header(), touched)
	}
	return err
}

// mergeHeaders writes the headers of touched unless the headers already name a rule with less remaining.
func mergeHeaders(h http.Header, touched []Usage) {
	if cur := h.Get("RateLimit-Remaining"); cur != "" {
		n, err := strconv.ParseInt(cur, 10, 64)
		if err == nil {
			kept := touched[:0:0]
			for _, u := range touched {
				if u.Rule != "" && u.Remaining < n {
					kept = append(kept, u)
				}
			}
			touched = kept
		}
	}
	setHeaders(h, touched)
}

// RefusalStatus is the HTTP status of the refusal (limit.Refusal).
func (e *RefusedError) RefusalStatus() int { return cmp.Or(e.Status, http.StatusTooManyRequests) }

// RetryAfterSeconds is the Retry-After value (limit.Refusal).
func (e *RefusedError) RetryAfterSeconds() string { return e.retryAfterHeader() }
