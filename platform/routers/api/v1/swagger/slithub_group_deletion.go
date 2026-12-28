// slithub: BR-ORG-01-028
// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package swagger // slithub: BR-ORG-01-028

import (
	api "gitea.dev/modules/structs"
)

// SlithubGroupDeletion
// swagger:response SlithubGroupDeletion
type swaggerResponseSlithubGroupDeletion struct {
	// in:body
	Body api.SlithubGroupDeletion `json:"body"`
}

// SlithubGroupDeletionList
// swagger:response SlithubGroupDeletionList
type swaggerResponseSlithubGroupDeletionList struct {
	// in:body
	Body []api.SlithubGroupDeletion `json:"body"`
}

// swagger:parameters slithubGroupDeletionParameterBodies
type swaggerSlithubGroupDeletionParameterBodies struct {
	// in:body
	SlithubPurgeGroupOption api.SlithubPurgeGroupOption

	// in:body
	SlithubRecreateGroupOption api.SlithubRecreateGroupOption
}
