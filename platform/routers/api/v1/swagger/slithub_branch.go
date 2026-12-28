// slithub: BR-REPO-03-040
// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package swagger // slithub: BR-REPO-03-040

import (
	api "gitea.dev/modules/structs"
)

// SlithubDeletedBranches
// swagger:response SlithubDeletedBranches
type swaggerResponseSlithubDeletedBranches struct {
	// in:body
	Body api.SlithubDeletedBranches `json:"body"`
}
