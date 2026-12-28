// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

// KeyMirrorRepoEnabled re-enables mirroring for one repository while it is off instance-wide (BR-REPO-03-024).
const KeyMirrorRepoEnabled = "mirror.repo_enabled"

func init() {
	register(&Entry{
		Key: KeyMirrorRepoEnabled, Kind: KindSwitch, Type: TypeBool,
		Description: "Mirroring of this repository stays on while mirroring is disabled instance-wide (BR-REPO-03-024).",
		Default:     func() any { return false },
		Scopes:      []ScopeKind{ScopeRepo}, AdminOnly: true,
	})
}
