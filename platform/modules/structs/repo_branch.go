// Copyright 2016 The Gogs Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs

import (
	"time"
)

// Branch represents a repository branch
type Branch struct {
	// Name is the branch name
	Name string `json:"name"`
	// Commit contains the latest commit information for this branch
	Commit *PayloadCommit `json:"commit"`
	// Protected indicates if the branch is protected
	Protected bool `json:"protected"`
	// RequiredApprovals is the number of required approvals for pull requests
	RequiredApprovals int64 `json:"required_approvals"`
	// EnableStatusCheck indicates if status checks are enabled
	EnableStatusCheck bool `json:"enable_status_check"`
	// StatusCheckContexts contains the list of required status check contexts
	StatusCheckContexts []string `json:"status_check_contexts"`
	// UserCanPush indicates if the current user can push to this branch
	UserCanPush bool `json:"user_can_push"`
	// UserCanMerge indicates if the current user can merge to this branch
	UserCanMerge bool `json:"user_can_merge"`
	// EffectiveBranchProtectionName is the name of the effective branch protection rule
	EffectiveBranchProtectionName string `json:"effective_branch_protection_name"`
}

// BranchProtection represents a branch protection for a repository
type BranchProtection struct {
	// Deprecated: true
	BranchName string `json:"branch_name"`
	// RuleName is the name of the branch protection rule
	RuleName string `json:"rule_name"`
	// Priority is the priority of this branch protection rule
	Priority                      int64    `json:"priority"`
	EnablePush                    bool     `json:"enable_push"`
	EnablePushWhitelist           bool     `json:"enable_push_whitelist"`
	PushWhitelistUsernames        []string `json:"push_whitelist_usernames"`
	PushWhitelistTeams            []string `json:"push_whitelist_teams"`
	PushWhitelistDeployKeys       bool     `json:"push_whitelist_deploy_keys"`
	EnableForcePush               bool     `json:"enable_force_push"`
	EnableForcePushAllowlist      bool     `json:"enable_force_push_allowlist"`
	ForcePushAllowlistUsernames   []string `json:"force_push_allowlist_usernames"`
	ForcePushAllowlistTeams       []string `json:"force_push_allowlist_teams"`
	ForcePushAllowlistDeployKeys  bool     `json:"force_push_allowlist_deploy_keys"`
	EnableMergeWhitelist          bool     `json:"enable_merge_whitelist"`
	MergeWhitelistUsernames       []string `json:"merge_whitelist_usernames"`
	MergeWhitelistTeams           []string `json:"merge_whitelist_teams"`
	EnableBypassAllowlist         bool     `json:"enable_bypass_allowlist"`
	BypassAllowlistUsernames      []string `json:"bypass_allowlist_usernames"`
	BypassAllowlistTeams          []string `json:"bypass_allowlist_teams"`
	EnableStatusCheck             bool     `json:"enable_status_check"`
	StatusCheckContexts           []string `json:"status_check_contexts"`
	RequiredApprovals             int64    `json:"required_approvals"`
	EnableApprovalsWhitelist      bool     `json:"enable_approvals_whitelist"`
	ApprovalsWhitelistUsernames   []string `json:"approvals_whitelist_username"`
	ApprovalsWhitelistTeams       []string `json:"approvals_whitelist_teams"`
	BlockOnRejectedReviews        bool     `json:"block_on_rejected_reviews"`
	BlockOnOfficialReviewRequests bool     `json:"block_on_official_review_requests"`
	BlockOnCodeownerReviews       bool     `json:"block_on_codeowner_reviews"`
	BlockOnOutdatedBranch         bool     `json:"block_on_outdated_branch"`
	DismissStaleApprovals         bool     `json:"dismiss_stale_approvals"`
	IgnoreStaleApprovals          bool     `json:"ignore_stale_approvals"`
	RequireSignedCommits          bool     `json:"require_signed_commits"`
	ProtectedFilePatterns         string   `json:"protected_file_patterns"`
	UnprotectedFilePatterns       string   `json:"unprotected_file_patterns"`
	BlockAdminMergeOverride       bool     `json:"block_admin_merge_override"`
	// StatusCheckSources pins a required check (a key of status_check_contexts) to the login of the account that reports it // slithub: BR-REPO-05-007
	StatusCheckSources map[string]string `json:"status_check_sources"` // slithub: BR-REPO-05-007
	// swagger:strfmt date-time
	Created time.Time `json:"created_at"`
	// swagger:strfmt date-time
	Updated time.Time `json:"updated_at"`

	PushWhitelistRoles             []string `json:"push_whitelist_roles"`               // slithub: BR-REPO-05-013
	PushWhitelistGroups            []string `json:"push_whitelist_groups"`              // slithub: BR-REPO-05-013
	PushWhitelistApps              []int64  `json:"push_whitelist_apps"`                // slithub: BR-REPO-05-013
	MergeWhitelistRoles            []string `json:"merge_whitelist_roles"`              // slithub: BR-REPO-05-013
	MergeWhitelistGroups           []string `json:"merge_whitelist_groups"`             // slithub: BR-REPO-05-013
	MergeWhitelistApps             []int64  `json:"merge_whitelist_apps"`               // slithub: BR-REPO-05-013
	BypassAllowlistRoles           []string `json:"bypass_allowlist_roles"`             // slithub: BR-REPO-05-016
	BypassAllowlistApps            []int64  `json:"bypass_allowlist_apps"`              // slithub: BR-REPO-05-016
	BypassPullRequestOnlyUsernames []string `json:"bypass_pull_request_only_usernames"` // slithub: BR-REPO-05-016
	BypassPullRequestOnlyTeams     []string `json:"bypass_pull_request_only_teams"`     // slithub: BR-REPO-05-016
	BypassPullRequestOnlyRoles     []string `json:"bypass_pull_request_only_roles"`     // slithub: BR-REPO-05-016
	BypassPullRequestOnlyApps      []int64  `json:"bypass_pull_request_only_apps"`      // slithub: BR-REPO-05-016
}

// CreateBranchProtectionOption options for creating a branch protection
type CreateBranchProtectionOption struct {
	// Deprecated: true
	BranchName                    string   `json:"branch_name"`
	RuleName                      string   `json:"rule_name"`
	Priority                      int64    `json:"priority"`
	EnablePush                    bool     `json:"enable_push"`
	EnablePushWhitelist           bool     `json:"enable_push_whitelist"`
	PushWhitelistUsernames        []string `json:"push_whitelist_usernames"`
	PushWhitelistTeams            []string `json:"push_whitelist_teams"`
	PushWhitelistDeployKeys       bool     `json:"push_whitelist_deploy_keys"`
	EnableForcePush               bool     `json:"enable_force_push"`
	EnableForcePushAllowlist      bool     `json:"enable_force_push_allowlist"`
	ForcePushAllowlistUsernames   []string `json:"force_push_allowlist_usernames"`
	ForcePushAllowlistTeams       []string `json:"force_push_allowlist_teams"`
	ForcePushAllowlistDeployKeys  bool     `json:"force_push_allowlist_deploy_keys"`
	EnableMergeWhitelist          bool     `json:"enable_merge_whitelist"`
	MergeWhitelistUsernames       []string `json:"merge_whitelist_usernames"`
	MergeWhitelistTeams           []string `json:"merge_whitelist_teams"`
	EnableBypassAllowlist         bool     `json:"enable_bypass_allowlist"`
	BypassAllowlistUsernames      []string `json:"bypass_allowlist_usernames"`
	BypassAllowlistTeams          []string `json:"bypass_allowlist_teams"`
	EnableStatusCheck             bool     `json:"enable_status_check"`
	StatusCheckContexts           []string `json:"status_check_contexts"`
	RequiredApprovals             int64    `json:"required_approvals"`
	EnableApprovalsWhitelist      bool     `json:"enable_approvals_whitelist"`
	ApprovalsWhitelistUsernames   []string `json:"approvals_whitelist_username"`
	ApprovalsWhitelistTeams       []string `json:"approvals_whitelist_teams"`
	BlockOnRejectedReviews        bool     `json:"block_on_rejected_reviews"`
	BlockOnOfficialReviewRequests bool     `json:"block_on_official_review_requests"`
	BlockOnCodeownerReviews       bool     `json:"block_on_codeowner_reviews"`
	BlockOnOutdatedBranch         bool     `json:"block_on_outdated_branch"`
	DismissStaleApprovals         bool     `json:"dismiss_stale_approvals"`
	IgnoreStaleApprovals          bool     `json:"ignore_stale_approvals"`
	RequireSignedCommits          bool     `json:"require_signed_commits"`
	ProtectedFilePatterns         string   `json:"protected_file_patterns"`
	UnprotectedFilePatterns       string   `json:"unprotected_file_patterns"`
	BlockAdminMergeOverride       bool     `json:"block_admin_merge_override"`
	// StatusCheckSources pins a required check (a key of status_check_contexts) to the login of the account that reports it // slithub: BR-REPO-05-007
	StatusCheckSources map[string]string `json:"status_check_sources"` // slithub: BR-REPO-05-007

	PushWhitelistRoles             []string `json:"push_whitelist_roles"`               // slithub: BR-REPO-05-013
	PushWhitelistGroups            []string `json:"push_whitelist_groups"`              // slithub: BR-REPO-05-013
	PushWhitelistApps              []int64  `json:"push_whitelist_apps"`                // slithub: BR-REPO-05-013
	MergeWhitelistRoles            []string `json:"merge_whitelist_roles"`              // slithub: BR-REPO-05-013
	MergeWhitelistGroups           []string `json:"merge_whitelist_groups"`             // slithub: BR-REPO-05-013
	MergeWhitelistApps             []int64  `json:"merge_whitelist_apps"`               // slithub: BR-REPO-05-013
	BypassAllowlistRoles           []string `json:"bypass_allowlist_roles"`             // slithub: BR-REPO-05-016
	BypassAllowlistApps            []int64  `json:"bypass_allowlist_apps"`              // slithub: BR-REPO-05-016
	BypassPullRequestOnlyUsernames []string `json:"bypass_pull_request_only_usernames"` // slithub: BR-REPO-05-016
	BypassPullRequestOnlyTeams     []string `json:"bypass_pull_request_only_teams"`     // slithub: BR-REPO-05-016
	BypassPullRequestOnlyRoles     []string `json:"bypass_pull_request_only_roles"`     // slithub: BR-REPO-05-016
	BypassPullRequestOnlyApps      []int64  `json:"bypass_pull_request_only_apps"`      // slithub: BR-REPO-05-016
	MergeWhitelistDeployKeys       *bool    `json:"merge_whitelist_deploy_keys"`        // slithub: BR-REPO-05-013
}

// EditBranchProtectionOption options for editing a branch protection
type EditBranchProtectionOption struct {
	Priority                      *int64   `json:"priority"`
	EnablePush                    *bool    `json:"enable_push"`
	EnablePushWhitelist           *bool    `json:"enable_push_whitelist"`
	PushWhitelistUsernames        []string `json:"push_whitelist_usernames"`
	PushWhitelistTeams            []string `json:"push_whitelist_teams"`
	PushWhitelistDeployKeys       *bool    `json:"push_whitelist_deploy_keys"`
	EnableForcePush               *bool    `json:"enable_force_push"`
	EnableForcePushAllowlist      *bool    `json:"enable_force_push_allowlist"`
	ForcePushAllowlistUsernames   []string `json:"force_push_allowlist_usernames"`
	ForcePushAllowlistTeams       []string `json:"force_push_allowlist_teams"`
	ForcePushAllowlistDeployKeys  *bool    `json:"force_push_allowlist_deploy_keys"`
	EnableMergeWhitelist          *bool    `json:"enable_merge_whitelist"`
	MergeWhitelistUsernames       []string `json:"merge_whitelist_usernames"`
	MergeWhitelistTeams           []string `json:"merge_whitelist_teams"`
	EnableBypassAllowlist         *bool    `json:"enable_bypass_allowlist"`
	BypassAllowlistUsernames      []string `json:"bypass_allowlist_usernames"`
	BypassAllowlistTeams          []string `json:"bypass_allowlist_teams"`
	EnableStatusCheck             *bool    `json:"enable_status_check"`
	StatusCheckContexts           []string `json:"status_check_contexts"`
	RequiredApprovals             *int64   `json:"required_approvals"`
	EnableApprovalsWhitelist      *bool    `json:"enable_approvals_whitelist"`
	ApprovalsWhitelistUsernames   []string `json:"approvals_whitelist_username"`
	ApprovalsWhitelistTeams       []string `json:"approvals_whitelist_teams"`
	BlockOnRejectedReviews        *bool    `json:"block_on_rejected_reviews"`
	BlockOnOfficialReviewRequests *bool    `json:"block_on_official_review_requests"`
	BlockOnCodeownerReviews       *bool    `json:"block_on_codeowner_reviews"`
	BlockOnOutdatedBranch         *bool    `json:"block_on_outdated_branch"`
	DismissStaleApprovals         *bool    `json:"dismiss_stale_approvals"`
	IgnoreStaleApprovals          *bool    `json:"ignore_stale_approvals"`
	RequireSignedCommits          *bool    `json:"require_signed_commits"`
	ProtectedFilePatterns         *string  `json:"protected_file_patterns"`
	UnprotectedFilePatterns       *string  `json:"unprotected_file_patterns"`
	BlockAdminMergeOverride       *bool    `json:"block_admin_merge_override"`
	// StatusCheckSources pins a required check (a key of status_check_contexts) to the login of the account that reports it // slithub: BR-REPO-05-007
	StatusCheckSources map[string]string `json:"status_check_sources"` // slithub: BR-REPO-05-007

	PushWhitelistRoles             []string `json:"push_whitelist_roles"`               // slithub: BR-REPO-05-013
	PushWhitelistGroups            []string `json:"push_whitelist_groups"`              // slithub: BR-REPO-05-013
	PushWhitelistApps              []int64  `json:"push_whitelist_apps"`                // slithub: BR-REPO-05-013
	MergeWhitelistRoles            []string `json:"merge_whitelist_roles"`              // slithub: BR-REPO-05-013
	MergeWhitelistGroups           []string `json:"merge_whitelist_groups"`             // slithub: BR-REPO-05-013
	MergeWhitelistApps             []int64  `json:"merge_whitelist_apps"`               // slithub: BR-REPO-05-013
	BypassAllowlistRoles           []string `json:"bypass_allowlist_roles"`             // slithub: BR-REPO-05-016
	BypassAllowlistApps            []int64  `json:"bypass_allowlist_apps"`              // slithub: BR-REPO-05-016
	BypassPullRequestOnlyUsernames []string `json:"bypass_pull_request_only_usernames"` // slithub: BR-REPO-05-016
	BypassPullRequestOnlyTeams     []string `json:"bypass_pull_request_only_teams"`     // slithub: BR-REPO-05-016
	BypassPullRequestOnlyRoles     []string `json:"bypass_pull_request_only_roles"`     // slithub: BR-REPO-05-016
	BypassPullRequestOnlyApps      []int64  `json:"bypass_pull_request_only_apps"`      // slithub: BR-REPO-05-016
	MergeWhitelistDeployKeys       *bool    `json:"merge_whitelist_deploy_keys"`        // slithub: BR-REPO-05-013
}

// UpdateBranchProtectionPriories a list to update the branch protection rule priorities
type UpdateBranchProtectionPriories struct {
	IDs []int64 `json:"ids"`
}

type MergeUpstreamRequest struct {
	Branch string `json:"branch"`
	FfOnly bool   `json:"ff_only"`
}

type MergeUpstreamResponse struct {
	MergeStyle string `json:"merge_type"`
}
