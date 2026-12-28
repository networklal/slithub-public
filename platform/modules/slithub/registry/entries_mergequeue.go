// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

// Merge queue entries (contract W18-CR05a D15, BR-CR-05-017, BR-CR-05-014 Rule 2).
const (
	KeyMergeQueueMaxEntries = "merge_queue.max_entries"
	KeyAutomergeEnabled     = "automerge.enabled"
)

func init() {
	register(&Entry{
		Key: KeyMergeQueueMaxEntries, Kind: KindLimit, Type: TypeInt, Unit: "requests",
		Description: "Most change requests waiting in the merge queue of one target branch.",
		Default:     func() any { return int64(50) },
		Min:         1, Max: 500,
		Scopes: allScopes,
	})
	register(&Entry{
		Key: KeyAutomergeEnabled, Kind: KindSwitch, Type: TypeBool,
		Description: "Allow change requests to be set to merge automatically when their checks succeed.",
		Default:     func() any { return true },
		Scopes:      allScopes, Copied: true, Lockable: true,
	})
}
