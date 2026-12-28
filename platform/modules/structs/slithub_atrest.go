// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: NFR-014

import "time"

// SlithubEncryptionAtRest is the at-rest attestation status (AR-05).
type SlithubEncryptionAtRest struct {
	// true only when both stores are attested bitlocker or luks
	Attested bool                 `json:"attested"`
	Items    []*SlithubAtRestItem `json:"items"`
	Warnings []string             `json:"warnings"`
}

// SlithubAtRestItem is one attested store.
type SlithubAtRestItem struct {
	// storage.disk_encryption or storage.backup_encryption
	Key   string `json:"key"`
	Value string `json:"value"`
	// 0 when the default applies
	AttestedBy     int64  `json:"attested_by"`
	AttestedByName string `json:"attested_by_name"`
	// null when the default applies
	// swagger:strfmt date-time
	AttestedAt *time.Time `json:"attested_at"`
}
