// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package swagger // slithub: BR-CR-04-008

import (
	api "gitea.dev/modules/structs"
)

// SlithubApprovalRule
// swagger:response SlithubApprovalRule
type swaggerResponseSlithubApprovalRule struct {
	// in:body
	Body api.SlithubApprovalRule `json:"body"`
}

// SlithubApprovalRuleList
// swagger:response SlithubApprovalRuleList
type swaggerResponseSlithubApprovalRuleList struct {
	// in:body
	Body []api.SlithubApprovalRule `json:"body"`
}

// swagger:parameters slithubApprovalRuleParameterBodies
type swaggerParameterSlithubApprovalRule struct {
	// in:body
	SlithubCreateApprovalRuleOption api.SlithubCreateApprovalRuleOption
	// in:body
	SlithubEditApprovalRuleOption api.SlithubEditApprovalRuleOption
}
