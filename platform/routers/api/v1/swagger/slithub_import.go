// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package swagger // slithub: BR-MIG-01-013

import (
	api "gitea.dev/modules/structs"
)

// SlithubImportStarted
// swagger:response SlithubImportStarted
type swaggerResponseSlithubImportStarted struct {
	// in:body
	Body api.SlithubImportStarted `json:"body"`
}

// SlithubImportStatus
// swagger:response SlithubImportStatus
type swaggerResponseSlithubImportStatus struct {
	// in:body
	Body api.SlithubImportStatus `json:"body"`
}
