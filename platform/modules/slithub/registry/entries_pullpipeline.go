// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

// KeyActionsPullProtected lets change-request pipelines read protected variables and run on protected runners
// (contract W18-CR0608 D6, BR-CR-06-013).
const KeyActionsPullProtected = "actions.pull_protected_variables_runners"

func init() {
	register(&Entry{
		Key: KeyActionsPullProtected, Kind: KindSwitch, Type: TypeBool,
		Description: "Change-request pipelines may read protected variables and run on protected runners when source and target branches are protected, in the same repository, and the user who started the pipeline can push or merge to the target (BR-CR-06-013).",
		Default:     func() any { return false },
		Scopes:      allScopes, Copied: true, Lockable: true,
	})
}
