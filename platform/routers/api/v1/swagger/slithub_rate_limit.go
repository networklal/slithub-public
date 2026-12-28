// slithub: BR-PLANS-06-005
// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package swagger // slithub: BR-PLANS-06-005

import (
	api "gitea.dev/modules/structs"
)

// SlithubRateLimitStatus
// swagger:response SlithubRateLimitStatus
type swaggerResponseSlithubRateLimitStatus struct {
	// in:body
	Body api.SlithubRateLimitStatus `json:"body"`
}
