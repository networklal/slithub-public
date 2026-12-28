// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package swagger // slithub: BR-IAM-06-027

import (
	api "gitea.dev/modules/structs"
)

// SlithubCredentialList
// swagger:response SlithubCredentialList
type swaggerSlithubCredentialList struct {
	// in:body
	Body []api.SlithubCredential `json:"body"`
}

// SlithubCredentialCounts
// swagger:response SlithubCredentialCounts
type swaggerSlithubCredentialCounts struct {
	// in:body
	Body api.SlithubCredentialCounts `json:"body"`
}

// swagger:parameters slithubCredentialParameterBodies
type swaggerSlithubCredentialParameterBodies struct {
	// in:body
	SlithubCredentialBulkDeleteOption api.SlithubCredentialBulkDeleteOption
}

// SlithubCredentialTypeList
// swagger:response SlithubCredentialTypeList
type swaggerSlithubCredentialTypeList struct {
	// in:body
	Body []api.SlithubCredentialType `json:"body"`
}
