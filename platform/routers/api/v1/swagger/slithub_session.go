// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package swagger // slithub: BR-IAM-01-005

import (
	api "gitea.dev/modules/structs"
)

// SlithubSessionList
// swagger:response SlithubSessionList
type swaggerSlithubSessionList struct {
	// in:body
	Body []api.SlithubSession `json:"body"`
}
