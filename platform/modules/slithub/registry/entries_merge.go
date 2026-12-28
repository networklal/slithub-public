// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

// KeyMergeThreadsResolved is the thread block (contract W18-CR04b D7, BR-CR-04-022). Organisation and instance
// values act on repositories through a lock only (A-349).
const KeyMergeThreadsResolved = "merge.threads_resolved"

// The pipeline check of a top-level group (contract W18-CR09 D1, BR-CR-09-001).
const (
	KeyMergePipelineRequired      = "merge.pipeline_required"
	KeyMergeSkippedPipelinePasses = "merge.skipped_pipeline_passes"
)

func init() {
	register(&Entry{
		Key: KeyMergeThreadsResolved, Kind: KindSwitch, Type: TypeBool,
		Description: "Block merging while a change request has unresolved discussion threads.",
		Default:     func() any { return false },
		Scopes:      allScopes, Copied: true, Lockable: true, OwnerLockable: true,
	})
}

func init() {
	for key, description := range map[string]string{
		KeyMergePipelineRequired:      "Require a successful pipeline before merge.",
		KeyMergeSkippedPipelinePasses: "Count a skipped pipeline as passing.",
	} {
		register(&Entry{
			Key: key, Kind: KindSwitch, Type: TypeBool, Description: description,
			Default: func() any { return false },
			Scopes:  []ScopeKind{ScopeOrg}, RootOnly: true,
		})
	}
}
