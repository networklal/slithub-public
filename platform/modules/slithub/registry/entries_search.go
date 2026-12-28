// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

// Search bounds (contract W18-SEARCH01a D7).
const (
	KeySearchMinQueryLength  = "search.min_query_length"
	KeySearchMaxRepositories = "search.max_repositories"
)

func init() {
	register(&Entry{
		Key: KeySearchMinQueryLength, Unit: "characters", Kind: KindLimit, Type: TypeInt,
		Description: "Shortest search query the results view accepts; shorter queries are refused with a message (BR-SEARCH-01-001, Proposed 2).",
		Default:     func() any { return int64(2) },
		Min:         1, Max: 20,
		Scopes: []ScopeKind{ScopeInstance}, AdminOnly: true,
	}, &Entry{
		Key: KeySearchMaxRepositories, Unit: "repositories", Kind: KindLimit, Type: TypeInt,
		Description: "Issue and merge request searches over more readable repositories than this must be narrowed with repo:, user: or org: (BR-SEARCH-01-030, reference 10,000).",
		Default:     func() any { return int64(10000) },
		Min:         1, Max: 30000,
		Scopes: []ScopeKind{ScopeInstance}, AdminOnly: true,
	})
}
