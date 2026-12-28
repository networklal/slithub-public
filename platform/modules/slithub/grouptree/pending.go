// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package grouptree

import "sync"

// shortcut: in-process set, one node, filled by models/slithub/group.Load with the tree (contract S11 4.1).
var (
	pendingMu sync.RWMutex
	pending   = map[int64]bool{}
)

// SetPending replaces the set of groups pending deletion (BR-ORG-01-028).
func SetPending(orgIDs []int64) {
	s := make(map[int64]bool, len(orgIDs))
	for _, id := range orgIDs {
		s[id] = true
	}
	pendingMu.Lock()
	pending = s
	pendingMu.Unlock()
}

// IsPendingDeletion reports whether orgID or one of its ancestors is pending deletion; no query.
func IsPendingDeletion(orgID int64) bool {
	pendingMu.RLock()
	defer pendingMu.RUnlock()
	if len(pending) == 0 {
		return false
	}
	if pending[orgID] {
		return true
	}
	for _, a := range Ancestors(orgID) {
		if pending[a] {
			return true
		}
	}
	return false
}
