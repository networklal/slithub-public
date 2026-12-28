// slithub: BR-PLANS-01-011
// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package swagger // slithub: BR-PLANS-01-011

import (
	api "gitea.dev/modules/structs"
)

// SlithubEnvironment
// swagger:response SlithubEnvironment
type swaggerResponseSlithubEnvironment struct {
	// in:body
	Body api.SlithubEnvironment `json:"body"`
}

// SlithubEnvironmentList
// swagger:response SlithubEnvironmentList
type swaggerResponseSlithubEnvironmentList struct {
	// in:body
	Body api.SlithubEnvironmentList `json:"body"`
}

// SlithubBranchPolicy
// swagger:response SlithubBranchPolicy
type swaggerResponseSlithubBranchPolicy struct {
	// in:body
	Body api.SlithubBranchPolicy `json:"body"`
}

// SlithubBranchPolicyList
// swagger:response SlithubBranchPolicyList
type swaggerResponseSlithubBranchPolicyList struct {
	// in:body
	Body api.SlithubBranchPolicyList `json:"body"`
}

// SlithubEnvironmentSecretList
// swagger:response SlithubEnvironmentSecretList
type swaggerResponseSlithubEnvironmentSecretList struct {
	// in:body
	Body api.SlithubEnvironmentSecretList `json:"body"`
}

// SlithubPendingDeploymentList
// swagger:response SlithubPendingDeploymentList
type swaggerResponseSlithubPendingDeploymentList struct {
	// in:body
	Body []api.SlithubPendingDeployment `json:"body"`
}

// SlithubDeploymentReviewList
// swagger:response SlithubDeploymentReviewList
type swaggerResponseSlithubDeploymentReviewList struct {
	// in:body
	Body []api.SlithubDeploymentReview `json:"body"`
}

// swagger:parameters slithubEnvironmentParameterBodies
type swaggerSlithubEnvironmentParameterBodies struct {
	// in:body
	SlithubEnvironmentOption api.SlithubEnvironmentOption
	// in:body
	SlithubBranchPolicyOption api.SlithubBranchPolicyOption
	// in:body
	SlithubEnvironmentSecretOption api.SlithubEnvironmentSecretOption
	// in:body
	SlithubReviewDeploymentsOption api.SlithubReviewDeploymentsOption
}
