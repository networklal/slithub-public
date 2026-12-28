// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

// Credential inventory entries (contract S22 section 3), kept out of the hot entries.go.
const (
	KeyCredentialCountCap      = "credential.count_cap"
	KeyCredentialBulkBatchSize = "credential.bulk_batch_size"
)

func init() {
	register(&Entry{
		Key: KeyCredentialCountCap, Unit: "credentials", Kind: KindLimit, Type: TypeInt,
		Description: "Largest count per credential type the inventory page shows; a larger count shows as the cap followed by + (BR-IAM-06-027).",
		Default:     func() any { return int64(10000) }, Min: 1, Max: 1000000,
		Scopes: []ScopeKind{ScopeInstance}, AdminOnly: true,
	}, &Entry{
		Key: KeyCredentialBulkBatchSize, Unit: "credentials", Kind: KindLimit, Type: TypeInt,
		Description: "Tokens and SSH keys deleted per transaction by an administrator bulk deletion (BR-IAM-06-030).",
		Default:     func() any { return int64(100) }, Min: 1, Max: 1000,
		Scopes: []ScopeKind{ScopeInstance}, AdminOnly: true,
	})
}
