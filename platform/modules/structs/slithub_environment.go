// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: BR-PLANS-01-011

import "time"

// Deployment environments (BR-PLANS-01-011), in the shape of the GitHub REST API.

// SlithubEnvironmentOption sets the whole rule set of an environment.
// swagger:model
type SlithubEnvironmentOption struct {
	// the named approvers, type "User"; none when omitted
	Reviewers []*SlithubEnvironmentReviewerOption `json:"reviewers"`
	// all branches when omitted or null
	DeploymentBranchPolicy *SlithubDeploymentBranchPolicy `json:"deployment_branch_policy"`
	// not supported, must be 0
	WaitTimer int `json:"wait_timer"`
	// not supported, must be false
	PreventSelfReview bool `json:"prevent_self_review"`
	// not supported, must be false
	CanAdminsBypass bool `json:"can_admins_bypass"`
}

// SlithubEnvironmentReviewerOption names one approver.
// swagger:model
type SlithubEnvironmentReviewerOption struct {
	Type string `json:"type"`
	ID   int64  `json:"id"`
}

// SlithubDeploymentBranchPolicy says which branches may deploy; exactly one flag is true.
// swagger:model
type SlithubDeploymentBranchPolicy struct {
	ProtectedBranches    bool `json:"protected_branches"`
	CustomBranchPolicies bool `json:"custom_branch_policies"`
}

// SlithubEnvironmentUser is a user named by an environment or a review.
// swagger:model
type SlithubEnvironmentUser struct {
	ID    int64  `json:"id"`
	Login string `json:"login"`
}

// SlithubEnvironmentReviewer is one approver of an environment.
// swagger:model
type SlithubEnvironmentReviewer struct {
	Type     string                  `json:"type"`
	Reviewer *SlithubEnvironmentUser `json:"reviewer"`
}

// SlithubProtectionRule is one rule of an environment.
// swagger:model
type SlithubProtectionRule struct {
	// required_reviewers or branch_policy
	Type string `json:"type"`
	// present on required_reviewers, also when empty
	Reviewers *[]*SlithubEnvironmentReviewer `json:"reviewers,omitempty"`
}

// SlithubEnvironment is a deployment environment.
// swagger:model
type SlithubEnvironment struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
	// swagger:strfmt date-time
	Created time.Time `json:"created_at"`
	// swagger:strfmt date-time
	Updated                time.Time                      `json:"updated_at"`
	CanAdminsBypass        bool                           `json:"can_admins_bypass"`
	ProtectionRules        []*SlithubProtectionRule       `json:"protection_rules"`
	DeploymentBranchPolicy *SlithubDeploymentBranchPolicy `json:"deployment_branch_policy"`
}

// SlithubEnvironmentList is one page of environments.
// swagger:model
type SlithubEnvironmentList struct {
	TotalCount   int64                 `json:"total_count"`
	Environments []*SlithubEnvironment `json:"environments"`
}

// SlithubBranchPolicyOption adds a branch name pattern.
// swagger:model
type SlithubBranchPolicyOption struct {
	Name string `json:"name"`
	// "branch" or omitted
	Type string `json:"type"`
}

// SlithubBranchPolicy is one branch name pattern.
// swagger:model
type SlithubBranchPolicy struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
	Type string `json:"type"`
}

// SlithubBranchPolicyList is one page of branch name patterns.
// swagger:model
type SlithubBranchPolicyList struct {
	TotalCount     int64                  `json:"total_count"`
	BranchPolicies []*SlithubBranchPolicy `json:"branch_policies"`
}

// SlithubEnvironmentSecretOption stores an environment secret.
// swagger:model
type SlithubEnvironmentSecretOption struct {
	Value string `json:"value"`
}

// SlithubEnvironmentSecret is the name of an environment secret; the value is never returned.
// swagger:model
type SlithubEnvironmentSecret struct {
	Name string `json:"name"`
	// swagger:strfmt date-time
	Created time.Time `json:"created_at"`
	// swagger:strfmt date-time
	Updated time.Time `json:"updated_at"`
}

// SlithubEnvironmentSecretList is one page of secret names.
// swagger:model
type SlithubEnvironmentSecretList struct {
	TotalCount int64                       `json:"total_count"`
	Secrets    []*SlithubEnvironmentSecret `json:"secrets"`
}

// SlithubEnvironmentRef identifies an environment.
// swagger:model
type SlithubEnvironmentRef struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

// SlithubPendingDeployment is an environment a run waits for.
// swagger:model
type SlithubPendingDeployment struct {
	Environment           *SlithubEnvironmentRef        `json:"environment"`
	WaitTimer             int                           `json:"wait_timer"`
	CurrentUserCanApprove bool                          `json:"current_user_can_approve"`
	Reviewers             []*SlithubEnvironmentReviewer `json:"reviewers"`
}

// SlithubReviewDeploymentsOption approves or rejects pending deployments.
// swagger:model
type SlithubReviewDeploymentsOption struct {
	EnvironmentIDs []int64 `json:"environment_ids"`
	// approved or rejected
	State   string `json:"state"`
	Comment string `json:"comment"`
}

// SlithubDeploymentReview is one stored decision.
// swagger:model
type SlithubDeploymentReview struct {
	Environment *SlithubEnvironmentRef  `json:"environment"`
	State       string                  `json:"state"`
	Comment     string                  `json:"comment"`
	User        *SlithubEnvironmentUser `json:"user"`
	// swagger:strfmt date-time
	Created time.Time `json:"created_at"`
}
