// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

// Access snapshot window of former members and collaborators (contract S32 section 3, BR-IAM-04-024).
const KeyOutsideSnapshotDays = "outside.snapshot_days"

func init() {
	register(&Entry{
		Key: KeyOutsideSnapshotDays, Unit: "days", Kind: KindLimit, Type: TypeInt,
		Description: "Days an access snapshot of a removed member or collaborator is kept for reinstatement (BR-IAM-04-024).",
		Default:     func() any { return int64(90) },
		Min:         1, Max: 3650,
		Scopes:    []ScopeKind{ScopeInstance},
		AdminOnly: true,
	})
}
