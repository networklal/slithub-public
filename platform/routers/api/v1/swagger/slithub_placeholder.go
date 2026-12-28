// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package swagger // slithub: BR-MIG-04-001

import (
	api "gitea.dev/modules/structs"
)

// SlithubPlaceholderList
// swagger:response SlithubPlaceholderList
type swaggerResponseSlithubPlaceholderList struct {
	// in:body
	Body []api.SlithubPlaceholder `json:"body"`
}

// SlithubReassignment
// swagger:response SlithubReassignment
type swaggerResponseSlithubReassignment struct {
	// in:body
	Body api.SlithubReassignment `json:"body"`
}

// swagger:parameters orgReassignPlaceholder
type swaggerParamsSlithubReassign struct {
	// in:body
	SlithubReassignOption api.SlithubReassignOption
}

// SlithubPlaceholderBulkResult // slithub: BR-MIG-04-008
// swagger:response SlithubPlaceholderBulkResult
type swaggerResponseSlithubPlaceholderBulkResult struct {
	// in:body
	Body api.SlithubPlaceholderBulkResult `json:"body"`
}

// swagger:parameters orgBulkReassignPlaceholders
type swaggerParamsSlithubBulkReassign struct {
	// in:body
	SlithubPlaceholderReassignOption api.SlithubPlaceholderReassignOption
}
