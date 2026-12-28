// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package replywindow decides whether a thread is too old to take replies (contract W18-COLLAB02 D3).
package replywindow // slithub: BR-COLLAB-02-001

import (
	"time"

	"gitea.dev/modules/slithub/registry"
	"gitea.dev/modules/timeutil"
)

// ClosedAt reports whether a thread started at created takes no more replies at now; days 0 or less is off.
func ClosedAt(created timeutil.TimeStamp, now time.Time, days int64) bool {
	return days > 0 && now.Unix() > int64(created)+days*86400
}

// Closed is ClosedAt for now and the instance's window.
func Closed(created timeutil.TimeStamp) bool {
	return ClosedAt(created, time.Now(), registry.Int(registry.KeyCommentReplyWindow, registry.Scope{Kind: registry.ScopeInstance}))
}
