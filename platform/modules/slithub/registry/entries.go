// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"gitea.dev/modules/setting"
)

// Registry keys (<area>.<name>).
const (
	KeyAuditRetentionDays     = "audit.retention_days"
	KeyAuditViewWindowDays    = "audit.view_window_days"
	KeyAuditVerifyPageSize    = "audit.verify_page_size"
	KeyRepoMaxCreation        = "repo.max_creation"
	KeyGraphqlMaxDepth        = "graphql.max_depth"
	KeyGraphqlMaxCost         = "graphql.max_cost"
	KeyGroupsMaxDepth         = "groups.max_depth"         // F5 D11
	KeyGroupsSubgroupCreation = "groups.subgroup_creation" // F5 D11
	GroupsSubgroupOwners      = "owners"                   // F5 D11
	GroupsSubgroupMaintainers = "maintainers"              // F5 D11

	KeyPushBranchNamePattern    = "push.branch_name_pattern"
	KeyPushCommitMessagePattern = "push.commit_message_pattern"
	KeyPushAuthorEmailDomains   = "push.author_email_domains"
	KeyPushForbiddenFileNames   = "push.forbidden_file_names"
	KeyPushMaxFileSizeMB        = "push.max_file_size_mb"
	KeyPushRejectSecrets        = "push.reject_secrets"
	KeyPushRejectSecretFiles    = "push.reject_secret_files" // slithub: BR-REPO-06-005
	KeyPushRequireSignedCommits = "push.require_signed_commits"
	KeyPushPatternMaxLength     = "push.pattern_max_length"
	KeyPushSecretScanMaxBytes   = "push.secret_scan_max_bytes"
	KeyPushSecretBypass         = "push.secret_bypass"   // slithub: BR-CR-07-020
	PushSecretBypassAdmins      = "admins"               // slithub: BR-CR-07-020
	PushSecretBypassWriters     = "writers"              // slithub: BR-CR-07-020
	PushSecretBypassNobody      = "nobody"               // slithub: BR-CR-07-020
	KeyCodeownersMaxBytes       = "codeowners.max_bytes" // slithub: BR-REPO-06-015

	KeyPushRejectPartialSignatures = "push.reject_partial_signatures" // slithub: BR-REPO-06-009

	// F7 rate limits (BR-ADMIN-09-001): <surface>_per_minute refills, <surface>_burst caps the bucket.
	KeyRatelimitWebAnonPerMinute = "ratelimit.web_anon_per_minute"
	KeyRatelimitWebAnonBurst     = "ratelimit.web_anon_burst"
	KeyRatelimitWebUserPerMinute = "ratelimit.web_user_per_minute"
	KeyRatelimitWebUserBurst     = "ratelimit.web_user_burst"
	KeyRatelimitAPIAnonPerMinute = "ratelimit.api_anon_per_minute"
	KeyRatelimitAPIAnonBurst     = "ratelimit.api_anon_burst"
	KeyRatelimitAPIUserPerMinute = "ratelimit.api_user_per_minute"
	KeyRatelimitAPIUserBurst     = "ratelimit.api_user_burst"
	KeyRatelimitGitPerMinute     = "ratelimit.git_per_minute"
	KeyRatelimitGitBurst         = "ratelimit.git_burst"
	KeyRatelimitSignInPerMinute  = "ratelimit.signin_per_minute"
	KeyRatelimitSignInBurst      = "ratelimit.signin_burst"

	KeyAuthReauthWindowMinutes = "auth.reauth_window_minutes" // F6 D3 (BR-IAM-01-010)
	KeySessionMaxLifetimeHours = "session.max_lifetime_hours" // X4-44 (BR-ADMIN-01-020, A-46)

	KeyGraphqlMaxBodyBytes    = "graphql.max_body_bytes"    // X1 X-07
	KeyIssuesTitleMaxLength   = "issues.title_max_length"   // X1 X-09
	KeyGroupsSegmentMaxLength = "groups.segment_max_length" // X1 X-10

	// S3 fixed-window limits (BR-PLANS-06-005, -007): <action>_limit requests per <action>_window seconds; 0 disables.
	KeyRatelimitMembersLimit           = "ratelimit.members_limit"
	KeyRatelimitMembersWindow          = "ratelimit.members_window"
	KeyRatelimitSearchLimit            = "ratelimit.search_limit"
	KeyRatelimitSearchWindow           = "ratelimit.search_window"
	KeyRatelimitSearchAnonLimit        = "ratelimit.search_anon_limit"
	KeyRatelimitSearchAnonWindow       = "ratelimit.search_anon_window"
	KeyRatelimitAutocompleteLimit      = "ratelimit.autocomplete_limit"
	KeyRatelimitAutocompleteWindow     = "ratelimit.autocomplete_window"
	KeyRatelimitAutocompleteAnonLimit  = "ratelimit.autocomplete_anon_limit"
	KeyRatelimitAutocompleteAnonWindow = "ratelimit.autocomplete_anon_window"
	KeyRatelimitIssueCreateLimit       = "ratelimit.issue_create_limit"
	KeyRatelimitIssueCreateWindow      = "ratelimit.issue_create_window"
	KeyRatelimitRepoCreateLimit        = "ratelimit.repo_create_limit"
	KeyRatelimitRepoCreateWindow       = "ratelimit.repo_create_window"
	KeyRatelimitGroupCreateLimit       = "ratelimit.group_create_limit"
	KeyRatelimitGroupCreateWindow      = "ratelimit.group_create_window"
	KeyRatelimitRepoImportLimit        = "ratelimit.repo_import_limit"
	KeyRatelimitRepoImportWindow       = "ratelimit.repo_import_window"
	KeyRatelimitSSHLimit               = "ratelimit.ssh_limit"
	KeyRatelimitSSHWindow              = "ratelimit.ssh_window"
	KeyRatelimitDependencyProxyLimit   = "ratelimit.dependency_proxy_limit"
	KeyRatelimitDependencyProxyWindow  = "ratelimit.dependency_proxy_window"
	KeyRatelimitPackageRegistryLimit   = "ratelimit.package_registry_limit"
	KeyRatelimitPackageRegistryWindow  = "ratelimit.package_registry_window"
	KeyRatelimitContentCreateLimit     = "ratelimit.content_create_limit"
	KeyRatelimitContentCreateWindow    = "ratelimit.content_create_window"
	KeyRatelimitContentHourLimit       = "ratelimit.content_hour_limit"
	KeyRatelimitContentHourWindow      = "ratelimit.content_hour_window"
	KeyRatelimitOAuthTokenLimit        = "ratelimit.oauth_token_limit"
	KeyRatelimitOAuthTokenWindow       = "ratelimit.oauth_token_window"
	KeyRatelimitProtectedPostLimit     = "ratelimit.protected_post_limit"
	KeyRatelimitProtectedPostWindow    = "ratelimit.protected_post_window"
	KeyRatelimitAuthFailureLimit       = "ratelimit.auth_failure_limit"
	KeyRatelimitAuthFailureWindow      = "ratelimit.auth_failure_window"
	KeyRatelimitConcurrentRequests     = "ratelimit.concurrent_requests"   // BR-PLANS-06-004
	KeyRatelimitSecondaryEnabled       = "ratelimit.secondary_enabled"     // BR-PLANS-06-004
	KeyRatelimitAuthBlockSeconds       = "ratelimit.auth_block_seconds"    // BR-PLANS-06-008
	KeyRatelimitAuthAllowlist          = "ratelimit.auth_allowlist"        // BR-PLANS-06-008
	KeyRatelimitProtectedPaths         = "ratelimit.protected_paths"       // BR-PLANS-06-008
	KeyRatelimitFlightMemorySeconds    = "ratelimit.flight_memory_seconds" // BR-PLANS-06-004, x3 review fix
	KeyPushFileBlockMB                 = "push.file_block_mb"              // BR-PLANS-06-017
	KeyPushFileWarnMB                  = "push.file_warn_mb"               // BR-PLANS-06-017

	KeyStorageDiskEncryption   = "storage.disk_encryption"   // NFR-014 (C3)
	KeyStorageBackupEncryption = "storage.backup_encryption" // NFR-014 (C3)
)

// checkPattern refuses a pattern longer than push.pattern_max_length runes (rule pattern_length) or one that is not
// RE2 (rule pattern), F10 D7.
func checkPattern(v any) error {
	p := v.(string)
	if n := Int(KeyPushPatternMaxLength, Scope{Kind: ScopeInstance}); int64(utf8.RuneCountInString(p)) > n {
		return fmt.Errorf("rule pattern_length: pattern is longer than %d characters", n)
	}
	if _, err := regexp.Compile(p); err != nil {
		return fmt.Errorf("rule pattern: %v", err)
	}
	return nil
}

// checkDomains refuses an empty item or one with "@" or a space in a comma-separated domain list (F10 D12).
func checkDomains(v any) error {
	p := v.(string)
	if p == "" {
		return nil
	}
	for _, d := range strings.Split(p, ",") {
		if d == "" || strings.ContainsAny(d, "@ ") {
			return fmt.Errorf("rule domain: %q is not a domain (comma-separated, no @ or spaces)", d)
		}
	}
	return nil
}

func pushString(key, unit, desc string, check func(any) error) *Entry {
	return &Entry{
		Key: key, Unit: unit, Kind: KindValue, Type: TypeString, Description: desc,
		Default: func() any { return "" }, Scopes: allScopes, Copied: true, Lockable: true, Check: check,
	}
}

func pushSwitch(key, desc string) *Entry {
	return &Entry{
		Key: key, Kind: KindSwitch, Type: TypeBool, Description: desc,
		Default: func() any { return false }, Scopes: allScopes, Copied: true, Lockable: true,
	}
}

var allScopes = []ScopeKind{ScopeInstance, ScopeOrg, ScopeRepo}

// ratelimit gives the per_minute and burst entries of one F7 surface (4.2); who names the clients in descriptions.
func ratelimit(perMinuteKey, burstKey, who string, perMinute, burst, refPerMinute int64) []*Entry {
	ref := strconv.FormatInt(refPerMinute, 10)
	return []*Entry{
		{
			Key: perMinuteKey, Unit: "requests per minute", Kind: KindLimit, Type: TypeInt,
			Description: "Refill rate for " + who + "; 0 disables; reference " + ref + ".",
			Default:     func() any { return perMinute },
			Min:         0, Max: 1000000,
			Scopes: []ScopeKind{ScopeInstance},
		},
		{
			Key: burstKey, Unit: "requests", Kind: KindLimit, Type: TypeInt,
			Description: "Requests " + who + " may send at once (bucket size); reference " + strconv.FormatInt(burst, 10) + ".",
			Default:     func() any { return burst },
			Min:         1, Max: 1000000,
			Scopes: []ScopeKind{ScopeInstance},
		},
	}
}

// window gives the limit and window entries of one S3 fixed-window action (contract S3 section 3); desc names
// what is counted and the BRD reference value.
func window(limitKey, windowKey, desc string, limit, window int64) []*Entry {
	return []*Entry{
		{
			Key: limitKey, Unit: "requests", Kind: KindLimit, Type: TypeInt,
			Description: desc + " allowed per window; 0 disables.",
			Default:     func() any { return limit },
			Min:         0, Max: 1000000,
			Scopes: []ScopeKind{ScopeInstance},
		},
		{
			Key: windowKey, Unit: "seconds", Kind: KindLimit, Type: TypeInt,
			Description: "Length of the fixed window of " + limitKey + "; reference " + strconv.FormatInt(window, 10) + ".",
			Default:     func() any { return window },
			Min:         1, Max: 86400,
			Scopes: []ScopeKind{ScopeInstance},
		},
	}
}

// checkCIDRs refuses an item of a comma-separated list that is not a CIDR range (S3 D9).
func checkCIDRs(v any) error {
	p := v.(string)
	if p == "" {
		return nil
	}
	for item := range strings.SplitSeq(p, ",") {
		if _, _, err := net.ParseCIDR(strings.TrimSpace(item)); err != nil {
			return fmt.Errorf("rule cidr: %s is not a CIDR range", item)
		}
	}
	return nil
}

// checkPaths refuses an item of a comma-separated path list that does not start with "/" (S3 D10).
func checkPaths(v any) error {
	p := v.(string)
	if p == "" {
		return nil
	}
	for item := range strings.SplitSeq(p, ",") {
		if !strings.HasPrefix(strings.TrimSpace(item), "/") {
			return fmt.Errorf("rule path: %s must start with /", item)
		}
	}
	return nil
}

func init() {
	// S3 (BR-PLANS-06-004, -005, -007, -008, -017); reference values of the BRD, A-31 to A-34
	register(window(KeyRatelimitMembersLimit, KeyRatelimitMembersWindow, "Member-listing API requests per user (reference 200 per 60 s, A-32)", 200, 60)...)
	register(window(KeyRatelimitSearchLimit, KeyRatelimitSearchWindow, "Searches per signed-in user (reference 30 per 60 s)", 30, 60)...)
	register(window(KeyRatelimitSearchAnonLimit, KeyRatelimitSearchAnonWindow, "Searches per unauthenticated address (reference 10 per 60 s)", 10, 60)...)
	register(window(KeyRatelimitAutocompleteLimit, KeyRatelimitAutocompleteWindow, "Autocomplete requests per signed-in user (reference 300 per 60 s)", 300, 60)...)
	register(window(KeyRatelimitAutocompleteAnonLimit, KeyRatelimitAutocompleteAnonWindow, "Autocomplete requests per unauthenticated address (reference 100 per 60 s)", 100, 60)...)
	register(window(KeyRatelimitIssueCreateLimit, KeyRatelimitIssueCreateWindow, "Issue creations per user (reference 200 per 60 s)", 200, 60)...)
	register(window(KeyRatelimitRepoCreateLimit, KeyRatelimitRepoCreateWindow, "Repository creations per user (reference 200 per day)", 200, 86400)...)
	register(window(KeyRatelimitGroupCreateLimit, KeyRatelimitGroupCreateWindow, "Organisation and group creations per user (reference 200 per day)", 200, 86400)...)
	register(window(KeyRatelimitRepoImportLimit, KeyRatelimitRepoImportWindow, "Repository imports per user (reference 6 per 60 s, A-33)", 6, 60)...)
	register(window(KeyRatelimitSSHLimit, KeyRatelimitSSHWindow, "SSH Git commands per user, repository and command (reference 600 per 60 s)", 600, 60)...)
	register(window(KeyRatelimitDependencyProxyLimit, KeyRatelimitDependencyProxyWindow, "Container registry (/v2/) requests per user (reference 1000 per 15 s, off by default)", 0, 15)...)
	register(window(KeyRatelimitPackageRegistryLimit, KeyRatelimitPackageRegistryWindow, "Package registry requests per address and owner (reference 4000 per 15 s)", 4000, 15)...)
	register(window(KeyRatelimitContentCreateLimit, KeyRatelimitContentCreateWindow, "Content creations (issues, comments, pull requests, releases) per user, secondary (reference 80 per 60 s)", 80, 60)...)
	register(window(KeyRatelimitContentHourLimit, KeyRatelimitContentHourWindow, "Content creations per user per hour, secondary (reference 500 per 3600 s)", 500, 3600)...)
	register(window(KeyRatelimitOAuthTokenLimit, KeyRatelimitOAuthTokenWindow, "OAuth token requests per address, secondary (reference 2000 per 3600 s)", 2000, 3600)...)
	register(window(KeyRatelimitProtectedPostLimit, KeyRatelimitProtectedPostWindow, "POST requests per address to one protected path (reference 10 per 60 s)", 10, 60)...)
	register(window(KeyRatelimitAuthFailureLimit, KeyRatelimitAuthFailureWindow, "Failed HTTP basic password sign-ins per address before a block (reference 300 per 60 s)", 300, 60)...)
	register(
		&Entry{
			Key: KeyRatelimitConcurrentRequests, Unit: "requests", Kind: KindLimit, Type: TypeInt,
			Description: "Requests one client may have in flight at once, secondary; 0 disables; reference 100.",
			Default:     func() any { return int64(100) },
			Min:         0, Max: 100000,
			Scopes: []ScopeKind{ScopeInstance},
		},
		&Entry{
			Key: KeyRatelimitFlightMemorySeconds, Unit: "seconds", Kind: KindLimit, Type: TypeInt,
			Description: "How long an ended request still counts on ratelimit.concurrent_requests for requests that arrived before it ended; reference 10.",
			Default:     func() any { return int64(10) },
			Min:         1, Max: 3600,
			Scopes: []ScopeKind{ScopeInstance},
		},
		&Entry{
			Key: KeyRatelimitSecondaryEnabled, Kind: KindSwitch, Type: TypeBool,
			Description: "Enforce the secondary limits (concurrency, content creation, OAuth token requests).",
			Default:     func() any { return true },
			Scopes:      []ScopeKind{ScopeInstance},
		},
		&Entry{
			Key: KeyRatelimitAuthBlockSeconds, Unit: "seconds", Kind: KindLimit, Type: TypeInt,
			Description: "How long an address stays blocked after too many failed basic sign-ins; reference 900 (15 minutes).",
			Default:     func() any { return int64(900) },
			Min:         1, Max: 86400,
			Scopes: []ScopeKind{ScopeInstance},
		},
		&Entry{
			Key: KeyRatelimitAuthAllowlist, Unit: "CIDR list", Kind: KindValue, Type: TypeString,
			Description: "Comma-separated address ranges never blocked after failed sign-ins and never throttled on protected paths.",
			Default:     func() any { return "" },
			Scopes:      []ScopeKind{ScopeInstance}, Check: checkCIDRs,
		},
		&Entry{
			Key: KeyRatelimitProtectedPaths, Unit: "paths", Kind: KindValue, Type: TypeString,
			Description: "Comma-separated paths whose POST requests count on ratelimit.protected_post_limit per address.",
			Default: func() any {
				return "/user/login,/user/sign_up,/user/forgot_password,/user/recover_account,/user/activate,/user/reauth,/repo/migrate,/user/two_factor,/user/two_factor/scratch,/user/link_account_signin,/user/settings/security/git_session,/user/saml/{source}/acs" // X4-08, X4-09 (contract X4 section 2 default); X10-12 the ACS
			},
			Scopes: []ScopeKind{ScopeInstance}, Check: checkPaths,
		},
		&Entry{
			Key: KeySessionMaxLifetimeHours, Unit: "hours", Kind: KindLimit, Type: TypeInt,
			Description: "Absolute lifetime of a web session counted from its password sign-in, remember-me included; 0 turns it off (BR-ADMIN-01-020, A-46).",
			Default:     func() any { return int64(0) },
			Min:         0, Max: 8760,
			Scopes: []ScopeKind{ScopeInstance}, AdminOnly: true,
		},
		&Entry{
			Key: KeyPushFileBlockMB, Unit: "MiB", Kind: KindLimit, Type: TypeInt,
			Description: "Pushes containing a new file of at least this size are refused; 0 disables; reference 100.",
			Default:     func() any { return int64(100) },
			Min:         0, Max: 102400,
			Scopes: allScopes, Lockable: true, AdminOnly: true, // A-12, A-18: a cap
		},
		&Entry{
			Key: KeyPushFileWarnMB, Unit: "MiB", Kind: KindLimit, Type: TypeInt,
			Description: "Pushes containing a new file of at least this size get a large-file warning; 0 disables; reference 50.",
			Default:     func() any { return int64(50) },
			Min:         0, Max: 102400,
			Scopes: allScopes, Lockable: true,
		},
	)
	register(
		&Entry{
			Key: KeyAuditRetentionDays, Unit: "days", Kind: KindLimit, Type: TypeInt,
			Description: "Audit events older than this are pruned; 0 keeps them forever.",
			Default:     func() any { return max(setting.Audit.RetentionDays, 0) },
			IniKey:      "[audit] RETENTION_DAYS",
			Min:         0, Max: 36500,
			Scopes: []ScopeKind{ScopeInstance},
		},
		&Entry{
			Key: KeyAuditViewWindowDays, Unit: "days", Kind: KindLimit, Type: TypeInt,
			Description: "How far back an audit event list reaches without a since filter; 0 means no default window.",
			Default:     func() any { return int64(90) },
			Min:         0, Max: 3650,
			Scopes: allScopes, Lockable: true,
		},
		&Entry{
			Key: KeyAuditVerifyPageSize, Unit: "events", Kind: KindLimit, Type: TypeInt,
			Description: "Number of audit chain rows the verification reads at a time.",
			Default:     func() any { return int64(1000) },
			Min:         1, Max: 10000,
			Scopes: []ScopeKind{ScopeInstance},
		},
		&Entry{
			Key: KeyRepoMaxCreation, Unit: "repositories", Kind: KindLimit, Type: TypeInt,
			Description: "Maximum number of repositories a user or organisation may create; 0 means no limit. The limit counts per group, not over the subtree.",
			Default:     func() any { return int64(max(setting.Repository.MaxCreationLimit, 0)) },
			IniKey:      "[repository] MAX_CREATION_LIMIT",
			Min:         0, Max: 1000000,
			Scopes: []ScopeKind{ScopeInstance, ScopeOrg}, Lockable: true, AdminOnly: true,
		},
		&Entry{
			Key: KeyGraphqlMaxDepth, Unit: "levels", Kind: KindLimit, Type: TypeInt,
			Description: "Deepest field nesting a GraphQL document may have; deeper documents are refused.",
			Default:     func() any { return int64(10) },
			Min:         1, Max: 50,
			Scopes: []ScopeKind{ScopeInstance},
		},
		&Entry{
			Key: KeyGraphqlMaxCost, Unit: "selections", Kind: KindLimit, Type: TypeInt,
			Description: "Most field selections a GraphQL document may expand to after fragments; larger documents are refused.",
			Default:     func() any { return int64(250) },
			Min:         1, Max: 10000,
			Scopes: []ScopeKind{ScopeInstance},
		},
		&Entry{
			Key: KeyGroupsMaxDepth, Unit: "levels", Kind: KindLimit, Type: TypeInt,
			Description: "Deepest level a group may have; a root group is level 1.",
			Default:     func() any { return int64(20) },
			Min:         1, Max: 20,
			Scopes: []ScopeKind{ScopeInstance},
		},
		&Entry{
			Key: KeyGroupsSubgroupCreation, Kind: KindValue, Type: TypeString,
			Description: "Who may create subgroups of a group: owners, or maintainers and owners.",
			Default:     func() any { return GroupsSubgroupMaintainers },
			Enum:        []string{GroupsSubgroupOwners, GroupsSubgroupMaintainers},
			Scopes:      []ScopeKind{ScopeInstance, ScopeOrg}, Lockable: true,
		},
		pushString(KeyPushBranchNamePattern, "regexp", "Pushed branch names must match this RE2 pattern; empty turns the rule off.", checkPattern),
		pushString(KeyPushCommitMessagePattern, "regexp", "Pushed commit messages must match this RE2 pattern; empty turns the rule off.", checkPattern),
		pushString(KeyPushAuthorEmailDomains, "domains", "Comma-separated domains pushed commit author emails must use; empty turns the rule off.", checkDomains),
		pushString(KeyPushForbiddenFileNames, "regexp", "Pushed file paths matching this RE2 pattern are refused; empty turns the rule off.", checkPattern),
		&Entry{
			Key: KeyPushMaxFileSizeMB, Unit: "MiB", Kind: KindLimit, Type: TypeInt,
			Description: "Pushed files larger than this are refused; 0 means no limit.",
			Default:     func() any { return int64(0) },
			Min:         0, Max: 102400,
			Scopes: allScopes, Copied: true, Lockable: true, AdminOnly: true, // A-18: a cap (A-12)
		},
		pushSwitch(KeyPushRejectSecrets, "Pushed files containing a known secret pattern are refused."),
		pushSwitch(KeyPushRejectSecretFiles, "Pushed files whose name is on the secret-bearing file list are refused."), // slithub: BR-REPO-06-005
		&Entry{ // slithub: BR-REPO-06-015
			Key: KeyCodeownersMaxBytes, Unit: "bytes", Kind: KindLimit, Type: TypeInt,
			Description: "Largest CODEOWNERS file read; a larger file blocks code owner approval and direct pushes.",
			Default:     func() any { return int64(3145728) },
			Min:         1, Max: 104857600,
			Scopes: []ScopeKind{ScopeInstance},
		},
		&Entry{ // slithub: BR-CR-07-020
			Key: KeyPushSecretBypass, Kind: KindValue, Type: TypeString, // slithub: BR-CR-07-020
			Description: "Who may push a known secret past push.reject_secrets by giving a reason: admins (repository administrators), writers (anyone allowed to push), or nobody.", // slithub: BR-CR-07-020
			Default:     func() any { return PushSecretBypassAdmins },                                                                                                                // slithub: BR-CR-07-020
			Enum:        []string{PushSecretBypassAdmins, PushSecretBypassWriters, PushSecretBypassNobody},                                                                           // slithub: BR-CR-07-020
			Scopes:      allScopes, Copied: true, Lockable: true,                                                                                                                     // slithub: BR-CR-07-020
		}, // slithub: BR-CR-07-020
		pushSwitch(KeyPushRequireSignedCommits, "Pushed commits must carry a signature verified against a known key."),
		pushSwitch(KeyPushRejectPartialSignatures, "Pushed commits that are only partially verified (signed by their committer, authored by another account) are refused when signed commits are required (vigilant mode)."), // slithub: BR-REPO-06-009
		&Entry{
			Key: KeyPushPatternMaxLength, Unit: "characters", Kind: KindLimit, Type: TypeInt,
			Description: "Longest push rule pattern accepted, in characters.",
			Default:     func() any { return int64(511) },
			Min:         1, Max: 4096,
			Scopes: []ScopeKind{ScopeInstance}, Lockable: true, // A-18; no scope below to bind
		},
		&Entry{
			Key: KeyPushSecretScanMaxBytes, Unit: "bytes", Kind: KindLimit, Type: TypeInt,
			Description: "Largest pushed file scanned for secrets; larger files are skipped, 0 scans none.",
			Default:     func() any { return int64(1048576) },
			Min:         0, Max: 104857600,
			Scopes: []ScopeKind{ScopeInstance}, Lockable: true, // A-18; no scope below to bind
		},
		&Entry{
			Key: KeyGraphqlMaxBodyBytes, Unit: "bytes", Kind: KindLimit, Type: TypeInt,
			Description: "Largest GraphQL request body accepted; larger bodies are refused with 413.",
			Default:     func() any { return int64(1048576) },
			Min:         1024, Max: 104857600,
			Scopes: []ScopeKind{ScopeInstance},
		},
		&Entry{
			Key: KeyIssuesTitleMaxLength, Unit: "characters", Kind: KindLimit, Type: TypeInt,
			Description: "Longest issue or change request title accepted through GraphQL; the column holds 255.",
			Default:     func() any { return int64(255) },
			Min:         1, Max: 255,
			Scopes: []ScopeKind{ScopeInstance},
		},
		&Entry{
			Key: KeyGroupsSegmentMaxLength, Unit: "characters", Kind: KindLimit, Type: TypeInt,
			Description: "Longest group path segment; the column holds 40.",
			Default:     func() any { return int64(40) },
			Min:         1, Max: 40,
			Scopes: []ScopeKind{ScopeInstance},
		},
		&Entry{
			Key: KeyAuthReauthWindowMinutes, Unit: "minutes", Kind: KindLimit, Type: TypeInt,
			Description: "How long a re-authentication stays valid for sensitive actions; each guarded state-changing request extends it (A-43).",
			Default:     func() any { return int64(120) },
			Min:         1, Max: 1440,
			Scopes: []ScopeKind{ScopeInstance},
		},
	)
	register(ratelimit(KeyRatelimitWebAnonPerMinute, KeyRatelimitWebAnonBurst, "unauthenticated web clients per address", 0, 3600, 60)...)
	register(ratelimit(KeyRatelimitWebUserPerMinute, KeyRatelimitWebUserBurst, "signed-in web clients per user", 0, 7200, 120)...)
	register(ratelimit(KeyRatelimitAPIAnonPerMinute, KeyRatelimitAPIAnonBurst, "unauthenticated API clients per address", 0, 3600, 60)...)
	register(ratelimit(KeyRatelimitAPIUserPerMinute, KeyRatelimitAPIUserBurst, "authenticated API clients per user", 0, 7200, 120)...)
	register(ratelimit(KeyRatelimitGitPerMinute, KeyRatelimitGitBurst, "Git over HTTPS clients per user or address", 0, 600, 10)...)
	register(ratelimit(KeyRatelimitSignInPerMinute, KeyRatelimitSignInBurst, "failed password sign-ins per address and user name", 5, 10, 5)...)
	register(atRest(KeyStorageDiskEncryption, "Operator attestation of the host disk encryption under the database and data volumes and the local backup sets (AR-05); the platform does not check the disk."),
		atRest(KeyStorageBackupEncryption, "Operator attestation of the encryption of the off-disk backup copy drive (AR-04, AR-05); the platform does not check the drive."))
	register( // observability entries (contract S12 section 3, C5 section 3, BR-ADMIN-07-002)
		obsLimit("alert.eval_interval_seconds", "seconds", "Interval of the observability alert evaluation (C5 D8, NFR-026).", 60, 10, 3600),
		obsLimit("alert.disk_free_min_mb", "MiB", "Free space of the data file system below which disk_low fires; 0 disables (C5 4.5).", 2048, 0, 1073741824),
		obsLimit("alert.audit_failures_max", "failures per evaluation", "Failed audit writes per evaluation above which audit_write_failed fires (C5 4.5).", 0, 0, 1000000),
		obsLimit("alert.chain_verify_hours", "hours", "Interval of the audit chain verification of audit_chain_broken (C5 4.5).", 24, 1, 720),
		obsLimit("alert.ratelimit_rejections_max", "rejections per evaluation", "Rate-limit rejections per evaluation above which ratelimit_surge fires (C5 4.5).", 100, 0, 1000000),
		obsLimit("alert.egress_refusals_max", "refusals per evaluation", "Egress refusals per evaluation above which egress_refused fires (C5 4.5).", 20, 0, 1000000),
		obsLimit("alert.log_write_errors_max", "errors per evaluation", "Log write errors per evaluation above which log_forward_failed fires (C5 4.5, BR-ADMIN-07-004).", 0, 0, 1000000),
		obsLimit("alert.erasure_failures_max", "failures per evaluation", "Failed erasures per evaluation above which erasure_failed fires (C5 4.5).", 0, 0, 1000000),
		obsLimit("alert.queue_items_max", "items", "Largest background queue backlog above which queue_backlog fires (C5 D26).", 1000, 1, 100000000),
		obsLimit("alert.backup_max_hours", "hours", "Hours without a successful nightly backup (schedule or gitea backup) after which backup_overdue fires; 0 disables (BR-ADMIN-06-009).", 26, 0, 8784),
		obsLimit("alert.outage_min_seconds", "seconds", "Gap without a good evaluation above which outage_detected fires after recovery (C5 D27, D28).", 180, 30, 86400),
		obsLimit("logs.view_lines", "lines", "Lines per file shown on the administration Logs page (C5 D24, BR-ADMIN-07-003).", 200, 10, 5000),
		obsLimit("logs.audit_export_batch", "rows", "Audit chain rows exported to audit.log per evaluation (C5 D11).", 500, 1, 10000),
		obsLimit("logs.git_refs_max", "refs", "Refs listed in a push log line and repo_push event (C5 D19).", 50, 1, 1000),
		obsLimit("logs.ua_max_bytes", "bytes", "Longest user agent kept in a request log line; 0 omits it (C5 4.1).", 200, 0, 4096),
		obsLimit("logs.request_id_max_bytes", "bytes", "Longest accepted request ID header value (C5 D3).", 40, 8, 256),
		obsLimit("logs.request_id_random_bytes", "bytes", "Random bytes of a generated request ID (C5 D3).", 8, 4, 32),
		obsLimit("bundle.standard_days", "days", "Period of the log files in a standard support bundle (C5 4.7, BR-ADMIN-07-019).", 2, 1, 31),
		obsLimit("bundle.extended_days", "days", "Period of the log files in an extended support bundle (C5 4.7).", 8, 1, 31),
		obsLimit("bundle.max_days", "days", "Largest period a support bundle may cover (C5 4.7).", 31, 1, 365),
		obsLimit("bundle.rate_kib_per_second", "KiB/s", "Read rate of log files while a support bundle is written (C5 D13).", 4096, 64, 1048576),
		&Entry{
			Key: "logs.level", Kind: KindValue, Type: TypeString, AdminOnly: true,
			Description: "Runtime log level override of the writers that inherit [log] LEVEL; config = no override (C5 D23, BR-ADMIN-07-003).",
			Default:     func() any { return "config" },
			Enum:        []string{"config", "trace", "debug", "info", "warn", "error"},
			Scopes:      []ScopeKind{ScopeInstance},
		},
	)
	// egress switches; the names repeat slithub/egress.All, whose test keeps the lists equal
	for _, d := range []string{"webhook", "migration", "lfs", "git", "openid", "oauth2", "avatar", "ldap", "smtp", "mailer", "packages", "siem", "logforward", "backup"} { // slithub: BR-ADMIN-03-029, BR-ADMIN-06-008
		register(&Entry{
			Key: "egress." + d + "_enabled", Kind: KindSwitch, Type: TypeBool,
			Description: "Allow outbound calls to " + d + ".",
			Default:     func() any { return false },
			Scopes:      []ScopeKind{ScopeInstance},
		})
	}
	// one switch per built-in import source (BR-MIG-01-001)
	for _, src := range ImportSources {
		register(&Entry{
			Key: KeyImportEnabled(src), Kind: KindSwitch, Type: TypeBool,
			Description: "Offer the " + src + " importer to users (BR-MIG-01-001).",
			Default:     func() any { return true },
			Scopes:      []ScopeKind{ScopeInstance}, AdminOnly: true,
		})
	}
}

// ImportSources are the built-in import sources in hub order; services/slithub/importer holds their titles.
var ImportSources = []string{"github", "gitea", "gitlab", "gogs", "onedev", "gitbucket", "codebase", "codecommit", "git", "bitbucketserver", "bitbucketcloud"}

// KeyImportEnabled is the switch of an import source.
func KeyImportEnabled(src string) string { return "import." + src + "_enabled" }

// obsLimit is an instance-only, administrator-only observability limit (S12 section 3).
func obsLimit(key, unit, desc string, def, minV, maxV int64) *Entry {
	e := instanceLimit(key, unit, desc, def, minV, maxV)
	e.AdminOnly = true
	return e
}

// atRest is an encryption-at-rest attestation entry (C3 section 3, NFR-014).
func atRest(key, desc string) *Entry {
	return &Entry{
		Key: key, Kind: KindValue, Type: TypeString, Description: desc,
		Default: func() any { return "unattested" },
		Enum:    []string{"unattested", "bitlocker", "luks", "none"},
		Scopes:  []ScopeKind{ScopeInstance}, AdminOnly: true,
	}
}
