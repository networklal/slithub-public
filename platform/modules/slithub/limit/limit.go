// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package limit is the leaf through which creation functions of every layer count the per-action limits of
// services/slithub/ratelimit (contract X4 Reading b, A-40): that package registers its counter at init, so models
// and services that it imports (directly or through services/slithub/audit) can count without an import cycle.
package limit

import (
	"context"
	"errors"
	"net/http"
	"sync"

	"gitea.dev/modules/log"
)

// Creation actions (S3 section 3).
const (
	ActionIssueCreate   = "issue_create"
	ActionContentCreate = "content_create"
	ActionContentHour   = "content_hour"
	ActionRepoCreate    = "repo_create"
	ActionGroupCreate   = "group_create"
	ActionRepoImport    = "repo_import"
)

// Refusal is a per-action refusal (*ratelimit.RefusedError).
type Refusal interface {
	error
	RefusalStatus() int
	RetryAfterSeconds() string
}

var counter func(ctx context.Context, userID int64, actions ...string) error

// SetCounter installs the counter; services/slithub/ratelimit calls it once at init.
func SetCounter(f func(ctx context.Context, userID int64, actions ...string) error) { counter = f }

// Installed reports whether a counter is installed (X7-05).
func Installed() bool { return counter != nil }

var noCounter sync.Once

// Count counts one creation of userID on each action in order; nil for userID <= 0 (system users are not counted).
// Without a counter it fails open and logs once: a missing counter is a wiring defect caught by a routers test, not a
// runtime failure, and refusing every creation would stop normal use. Sign-in and administrator surfaces never go
// through Count (contract X7 section 2, X7-05).
func Count(ctx context.Context, userID int64, actions ...string) error {
	if userID <= 0 {
		return nil
	}
	if counter == nil {
		noCounter.Do(func() { log.Error("slithub limit: no creation counter installed; per-action limits are not counted") })
		return nil
	}
	return counter(ctx, userID, actions...)
}

// CountIssue counts a new issue.
func CountIssue(ctx context.Context, userID int64) error {
	return Count(ctx, userID, ActionIssueCreate, ActionContentCreate, ActionContentHour)
}

// CountContent counts a new comment, pull request or release.
func CountContent(ctx context.Context, userID int64) error {
	return Count(ctx, userID, ActionContentCreate, ActionContentHour)
}

// CountRepo counts a new repository, or an import when migrating.
func CountRepo(ctx context.Context, userID int64, migrating bool) error {
	if migrating {
		return Count(ctx, userID, ActionRepoImport)
	}
	return Count(ctx, userID, ActionRepoCreate)
}

// AsRefusal finds a Refusal in err's chain.
func AsRefusal(err error) (Refusal, bool) {
	var r Refusal
	if err == nil || !errors.As(err, &r) {
		return nil, false
	}
	return r, true
}

// Prepare sets Retry-After on h and returns the refusal's status and message when err is a Refusal.
func Prepare(h http.Header, err error) (status int, msg string, ok bool) {
	r, ok := AsRefusal(err)
	if !ok {
		return 0, "", false
	}
	if after := r.RetryAfterSeconds(); after != "" { // slithub: BR-COLLAB-02-001
		h.Set("Retry-After", after) // slithub: BR-COLLAB-02-001
	} // slithub: BR-COLLAB-02-001
	return r.RefusalStatus(), r.Error(), true
}
