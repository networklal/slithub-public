// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package issuequery

// Scoped tells whether the query names repositories or owners (repo:, user:, org:).
func (q Query) Scoped() bool {
	repos, users, orgs := q.ScopeValues()
	return len(repos)+len(users)+len(orgs) > 0
}

// ScopeValues returns the values of the repo:, user: and org: tokens.
func (q Query) ScopeValues() (repos, users, orgs []string) {
	return q.values("repo"), q.values("user"), q.values("org")
}
