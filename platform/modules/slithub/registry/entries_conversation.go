// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry // slithub: BR-COLLAB-02-001

// Limits on conversations (contract W18-COLLAB02 D3, D4).
const (
	KeyCommentReplyWindow  = "comments.reply_window_days"
	KeyCommentMaxPerObject = "comments.max_per_object"
)

func init() {
	register(&Entry{
		Key: KeyCommentReplyWindow, Kind: KindLimit, Type: TypeInt, Unit: "days",
		Description: "Days after which a thread takes no more replies; 0 is no limit.",
		Default:     func() any { return int64(0) },
		Min:         0, Max: 3650, Scopes: []ScopeKind{ScopeInstance}, AdminOnly: true,
	})
	register(&Entry{
		Key: KeyCommentMaxPerObject, Kind: KindLimit, Type: TypeInt, Unit: "comments",
		Description: "Comments one issue or change request may hold.",
		Default:     func() any { return int64(5000) },
		Min:         1, Max: 1000000, Scopes: []ScopeKind{ScopeInstance}, AdminOnly: true,
	})
}
