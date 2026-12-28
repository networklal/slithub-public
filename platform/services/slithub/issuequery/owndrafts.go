// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package issuequery

import "xorm.io/builder"

// NotOwnDraft drops the change requests that doerID authored and that are drafts (SR-19, BR-CR-01-023 Rule 2).
// It reads issue columns only, so it is valid in every issue query.
func NotOwnDraft(doerID int64) builder.Cond {
	return builder.Not{builder.And(builder.Eq{"issue.poster_id": doerID}, draftCond(true))}
}

// HideOwnDrafts adds NotOwnDraft to the query and makes it active.
func (q *Query) HideOwnDrafts(doerID int64) { q.draftsHiddenOf = doerID }
