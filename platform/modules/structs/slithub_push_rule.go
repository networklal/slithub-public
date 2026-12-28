// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: BR-REPO-06-001

// SlithubPushRuleValues are the push rule values that apply to pushes (F10)
type SlithubPushRuleValues struct {
	BranchNamePattern    string `json:"branch_name_pattern"`
	CommitMessagePattern string `json:"commit_message_pattern"`
	AuthorEmailDomains   string `json:"author_email_domains"`
	ForbiddenFileNames   string `json:"forbidden_file_names"`
	MaxFileSizeMB        int64  `json:"max_file_size_mb"`
	RejectSecrets        bool   `json:"reject_secrets"`
	RejectSecretFiles    bool   `json:"reject_secret_files"` // slithub: BR-REPO-06-005
	RequireSignedCommits bool   `json:"require_signed_commits"`

	RejectPartialSignatures bool `json:"reject_partial_signatures"` // slithub: BR-REPO-06-009
}

// SlithubPushRules are a repository's push rules (F10)
type SlithubPushRules struct {
	// owner/name of the fork network's source repository whose rules apply, else ""
	ManagedBy string                `json:"managed_by"`
	Rules     SlithubPushRuleValues `json:"rules"`
}
