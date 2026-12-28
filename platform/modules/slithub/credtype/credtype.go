// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package credtype is the catalogue of credential types (contract S39, BR-IAM-05-001): key, label, prefix, owner,
// uses, expiry and format of every credential the platform issues or documents. The REST list, the secret scanner
// patterns and the log redaction rule are derived from it.
package credtype

import (
	"regexp"
	"strings"
)

// Keys of the issued opaque types; KeyProject and KeyGroup equal tokenscope.KindProject and KindGroup.
const (
	KeyPersonal           = "personal"
	KeyServiceAccount     = "service_account"
	KeyProject            = "project"
	KeyGroup              = "group"
	KeySCIM               = "scim"
	KeyInstallation       = "installation"
	KeyRunner             = "runner"
	KeyRunnerRegistration = "runner_registration"
	KeyJob                = "job"
	KeyDeploy             = "deploy"
	KeyOAuthClientSecret  = "oauth_client_secret"
	KeyOAuthGrantCode     = "oauth_grant_code"
)

// Values of Entry.Uses.
const (
	UseAPI                = "api"
	UseGitHTTPS           = "git_https"
	UseGitSSH             = "git_ssh"
	UseRegistries         = "registries"
	UseRunnerProtocol     = "runner_protocol"
	UseOAuthTokenEndpoint = "oauth_token_endpoint"
)

// Values of Entry.Format.
const (
	FormatOpaque = "opaque"
	FormatJWT    = "jwt"
	FormatSigned = "signed"
)

// Entry is one credential type. Prefix is shown without its trailing "_"; it is empty for a signed or not issued type.
type Entry struct {
	Key    string
	Label  string
	Prefix string
	Owner  string
	Uses   []string
	Expiry string
	Format string
	Issued bool
	Source string
}

var tokenUses = []string{UseAPI, UseGitHTTPS, UseRegistries}

// Catalogue is the single source of the credential types (contract S39 section 2 (a)).
var Catalogue = []Entry{
	{KeyPersonal, "personal access token", "slpat", "user", tokenUses, "optional; required and capped by the token policy (token.expiry_required, token.max_lifetime_days)", FormatOpaque, true, "models/auth/access_token.go NewAccessToken"},
	{KeyServiceAccount, "service account token", "slsat", "service account (bot)", tokenUses, "required unless service_account.token_no_expiry; capped by token.sa_max_lifetime_days", FormatOpaque, true, "routers/api/v1/slithub/token_serviceaccount.go"},
	{KeyProject, "project access token", "slprt", "project bot", tokenUses, "required (token policy)", FormatOpaque, true, "services/slithub/credential/resource.go"},
	{KeyGroup, "group access token", "slgrt", "group bot", tokenUses, "required (token policy)", FormatOpaque, true, "services/slithub/credential/resource.go"},
	{KeySCIM, "SCIM token", "slscim", "SCIM service account", []string{UseAPI}, "scim.token_days", FormatOpaque, true, "services/slithub/scim/token.go"},
	{KeyInstallation, "app installation token", "slinst", "app installation bot", []string{UseAPI, UseGitHTTPS}, "apps.token_minutes", FormatOpaque, true, "services/slithub/apps/mint.go"},
	{KeyRunner, "runner authentication token", "slrt", "runner (instance, organisation, repository or user)", []string{UseRunnerProtocol}, "none; rotated and revoked through the API", FormatOpaque, true, "models/actions/runner.go GenerateAndFillToken"},
	{KeyRunnerRegistration, "runner registration token", "slrrt", "runner scope (instance, organisation, repository or user)", []string{UseRunnerProtocol}, "until reset; refused while actions.runner_auth_tokens is on", FormatOpaque, true, "models/actions/runner_token.go NewRunnerToken"},
	{KeyJob, "job token", "sljob", "Actions task", tokenUses, "end of the job (actions.job_timeout_minutes)", FormatOpaque, true, "models/actions/task.go GenerateAndFillToken"},
	{KeyDeploy, "deploy token", "gdt", "repository", []string{UseGitHTTPS}, "per the deploy token rules", FormatOpaque, true, "models/deploykey/deploykey_token.go"},
	{KeyOAuthClientSecret, "OAuth client secret", "gto", "OAuth application", []string{UseOAuthTokenEndpoint}, "none", FormatOpaque, true, "models/auth/oauth2.go GenerateClientSecret"},
	{KeyOAuthGrantCode, "OAuth grant code", "gta", "OAuth grant", []string{UseOAuthTokenEndpoint}, "upstream grant code lifetime", FormatOpaque, true, "models/auth/oauth2.go GenerateNewAuthorizationCode"},
	// Signed short-lived types: identified by their format, no prefix (D-127).
	{"oauth_access_token", "OAuth access token", "", "OAuth grant (the user who authorised the application)", tokenUses, "[oauth2] ACCESS_TOKEN_EXPIRATION_TIME", FormatJWT, true, "services/oauth2_provider/token.go"},
	{"oauth_refresh_token", "OAuth refresh token", "", "OAuth grant (the user who authorised the application)", []string{UseOAuthTokenEndpoint}, "[oauth2] REFRESH_TOKEN_EXPIRATION_TIME", FormatJWT, true, "services/oauth2_provider/token.go"},
	{"package_registry_token", "package registry token", "", "the user it was minted for", []string{UseRegistries}, "short-lived (upstream)", FormatJWT, true, "services/packages/auth.go"},
	{"lfs_token", "LFS token", "", "the user it was minted for", []string{UseGitHTTPS}, "short-lived (upstream)", FormatJWT, true, "services/lfs/server.go"},
	{"actions_runtime_token", "Actions runtime token", "", "Actions task (run job)", []string{UseAPI}, "end of the job", FormatJWT, true, "services/actions/auth.go"},
	{"mail_reply_token", "incoming-mail reply token", "", "the user the mail was sent to", nil, "upstream token lifetime (used only by incoming mail)", FormatSigned, true, "services/mailer/token/token.go"},
	// Not issued on the platform: listed only (contract S39 section 2, section 8 question 2).
	{"impersonation", "impersonation token", "", "not issued", nil, "not issued", "", false, ""},
	{"trigger", "trigger token", "", "not issued", nil, "not issued", "", false, ""},
	{"feed", "feed token (feeds use a personal access token)", "", "not issued", nil, "not issued", "", false, ""},
	{"agent", "agent token", "", "not issued", nil, "not issued", "", false, ""},
	{"workspace", "workspace token", "", "not issued", nil, "not issued", "", false, ""},
	{"feature_flag", "feature flag token", "", "not issued", nil, "not issued", "", false, ""},
	{"app_user_to_server", "app user-to-server token", "", "app and user (not issued)", nil, "not issued", "", false, ""},
}

// Get returns the entry of key.
func Get(key string) (Entry, bool) {
	for _, e := range Catalogue {
		if e.Key == key {
			return e, true
		}
	}
	return Entry{}, false
}

// Prefix returns the prefix of key without "_", "" for a signed, not issued or unknown key.
func Prefix(key string) string {
	e, _ := Get(key)
	return e.Prefix
}

// TokenPrefix returns the prefix plus "_" of an access token type; an empty or unknown key gives the personal prefix.
// Used only by setNewTokenValue of models/auth.
func TokenPrefix(key string) string {
	if p := Prefix(key); p != "" {
		return p + "_"
	}
	return Prefix(KeyPersonal) + "_"
}

// Issued returns the issued entries that carry a prefix.
func Issued() []Entry {
	var out []Entry
	for _, e := range Catalogue {
		if e.Issued && e.Prefix != "" {
			out = append(out, e)
		}
	}
	return out
}

// ForValue returns the entry whose prefix starts s.
func ForValue(s string) (Entry, bool) {
	for _, e := range Issued() {
		if strings.HasPrefix(s, e.Prefix+"_") {
			return e, true
		}
	}
	return Entry{}, false
}

// TrimPrefix removes the prefix plus "_" of key from s when present.
func TrimPrefix(key, s string) string {
	if p := Prefix(key); p != "" {
		return strings.TrimPrefix(s, p+"_")
	}
	return s
}

// ValuePattern is the regexp source of one prefixed value; 20 is a repetition count, syntax, not a limit (A-50).
func ValuePattern(prefix string) string {
	return `\b` + regexp.QuoteMeta(prefix) + `_[A-Za-z0-9]{20,}`
}

var valueRegexp = func() *regexp.Regexp {
	var ps []string
	for _, e := range Issued() {
		ps = append(ps, regexp.QuoteMeta(e.Prefix))
	}
	return regexp.MustCompile(`\b(?:` + strings.Join(ps, "|") + `)_[A-Za-z0-9]{20,}`)
}()

// ValueRegexp matches a value of any issued prefixed type.
func ValueRegexp() *regexp.Regexp { return valueRegexp }
