// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package swagger // slithub: NFR-014

import (
	api "gitea.dev/modules/structs"
)

// SlithubEncryptionAtRest
// swagger:response SlithubEncryptionAtRest
type swaggerSlithubEncryptionAtRest struct {
	// in:body
	Body api.SlithubEncryptionAtRest `json:"body"`
}
