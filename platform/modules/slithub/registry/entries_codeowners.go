// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

// Code owner request entry (contract W18-CR03b D12, BR-CR-03-020 Rule 4).
const KeyCodeownersAutoRequest = "codeowners.auto_request"

func init() {
	register(&Entry{
		Key: KeyCodeownersAutoRequest, Kind: KindSwitch, Type: TypeBool,
		Description: "Request review from matching code owners with write access when a change request becomes ready.",
		Default:     func() any { return true },
		Scopes:      allScopes, Copied: true, Lockable: true,
	})
}
