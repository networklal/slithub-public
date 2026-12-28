// slithub: BR-REPO-06-001
// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package swagger // slithub: BR-REPO-06-001

import (
	api "gitea.dev/modules/structs"
)

// SlithubPushRules
// swagger:response SlithubPushRules
type swaggerResponseSlithubPushRules struct {
	// in:body
	Body api.SlithubPushRules `json:"body"`
}
