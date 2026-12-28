// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package swagger // slithub: BR-ORG-03-005

import (
	api "gitea.dev/modules/structs"
)

// SlithubRepoDeletionList
// swagger:response SlithubRepoDeletionList
type swaggerResponseSlithubRepoDeletionList struct {
	// in:body
	Body []api.SlithubRepoDeletion `json:"body"`
}
