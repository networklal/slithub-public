// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package swagger // slithub: BR-IAM-05-015

import (
	api "gitea.dev/modules/structs"
)

// SlithubOAuthAccessEntry
// swagger:response SlithubOAuthAccessEntry
type swaggerResponseSlithubOAuthAccessEntry struct {
	// in:body
	Body api.SlithubOAuthAccessEntry `json:"body"`
}

// SlithubOAuthAccessEntryList
// swagger:response SlithubOAuthAccessEntryList
type swaggerResponseSlithubOAuthAccessEntryList struct {
	// in:body
	Body []api.SlithubOAuthAccessEntry `json:"body"`
}

// swagger:parameters slithubOAuthAccessParameterBodies
type swaggerSlithubOAuthAccessParameterBodies struct {
	// in:body
	SlithubOAuthAccessRequestOption api.SlithubOAuthAccessRequestOption
}
