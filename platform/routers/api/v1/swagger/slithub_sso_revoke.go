// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package swagger // slithub: BR-IAM-06-029

import (
	api "gitea.dev/modules/structs"
)

// SlithubSSORevokeResult
// swagger:response SlithubSSORevokeResult
type swaggerResponseSlithubSSORevokeResult struct {
	// in:body
	Body api.SlithubSSORevokeResult `json:"body"`
}

// SlithubSSORevocationList
// swagger:response SlithubSSORevocationList
type swaggerResponseSlithubSSORevocationList struct {
	// in:body
	Body []api.SlithubSSORevocation `json:"body"`
}
