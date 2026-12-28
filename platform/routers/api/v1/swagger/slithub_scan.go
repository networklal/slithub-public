// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package swagger // slithub: BR-CR-02-019

import (
	api "gitea.dev/modules/structs"
)

// SlithubScanImport
// swagger:response SlithubScanImport
type swaggerResponseSlithubScanImport struct {
	// in:body
	Body api.SlithubScanImport `json:"body"`
}
