// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package swagger // slithub: BR-PLANS-01-001

import (
	api "gitea.dev/modules/structs"
)

// SlithubFeatureList
// swagger:response SlithubFeatureList
type swaggerResponseSlithubFeatureList struct {
	// in:body
	Body []api.SlithubFeature `json:"body"`
}
