// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package swagger // slithub: BR-ADMIN-08-005

import (
	api "gitea.dev/modules/structs"
)

// SlithubSSHHostKeys
// swagger:response SlithubSSHHostKeys
type swaggerSlithubSSHHostKeys struct {
	// in:body
	Body api.SlithubSSHHostKeys `json:"body"`
}
