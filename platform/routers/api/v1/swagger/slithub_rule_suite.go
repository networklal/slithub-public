// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package swagger // slithub: BR-REPO-05-030

import (
	api "gitea.dev/modules/structs"
)

// SlithubRuleSuiteList
// swagger:response SlithubRuleSuiteList
type swaggerResponseSlithubRuleSuiteList struct {
	// in:body
	Body []api.SlithubRuleSuite `json:"body"`
}

// slithub: BR-REPO-05-030
