// slithub: 0010
// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package swagger // slithub: 0010

import (
	api "gitea.dev/modules/structs"
)

// SlithubGroup
// swagger:response SlithubGroup
type swaggerResponseSlithubGroup struct {
	// in:body
	Body api.SlithubGroup `json:"body"`
}

// SlithubGroupTransfer
// swagger:response SlithubGroupTransfer
type swaggerResponseSlithubGroupTransfer struct {
	// in:body
	Body api.SlithubGroupTransfer `json:"body"`
}

// SlithubGroupTransferList
// swagger:response SlithubGroupTransferList
type swaggerResponseSlithubGroupTransferList struct {
	// in:body
	Body []api.SlithubGroupTransfer `json:"body"`
}

// SlithubGroupList
// swagger:response SlithubGroupList
type swaggerResponseSlithubGroupList struct {
	// in:body
	Body []api.SlithubGroup `json:"body"`
}

// swagger:parameters slithubGroupParameterBodies
type swaggerSlithubGroupParameterBodies struct {
	// in:body
	SlithubCreateSubgroupOption api.SlithubCreateSubgroupOption

	// in:body
	SlithubMoveGroupOption api.SlithubMoveGroupOption
}
