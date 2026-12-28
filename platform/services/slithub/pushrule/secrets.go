// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package pushrule

import (
	"path"
	"regexp"
	"slices"
	"strings"

	"gitea.dev/modules/slithub/credtype"
)

// secretPatterns are the built-in secret patterns of push.reject_secrets (D8). Repetition counts are syntax, not limits.
var secretPatterns = []struct {
	name string
	re   *regexp.Regexp
}{
	{"private_key", regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)},
	{"aws_access_key_id", regexp.MustCompile(`AKIA[0-9A-Z]{16}`)},
	{"github_token", regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{36}`)},
	{"gitlab_token", regexp.MustCompile(`glpat-[A-Za-z0-9_-]{20}`)},
}

// catalogPatterns are one pattern per issued prefixed credential type, named by its label (contract S39 2 (c),
// BR-IAM-05-001 #3): the refusal then names the type in words, e.g. "deploy token".
var catalogPatterns = func() []struct {
	name string
	re   *regexp.Regexp
} {
	var out []struct {
		name string
		re   *regexp.Regexp
	}
	for _, e := range credtype.Issued() {
		out = append(out, struct {
			name string
			re   *regexp.Regexp
		}{e.Label, regexp.MustCompile(credtype.ValuePattern(e.Prefix))})
	}
	return out
}()

// findSecret returns the name of the first secret pattern found in b, else "".
func findSecret(b []byte) string {
	for _, p := range secretPatterns {
		if p.re.Match(b) {
			return p.name
		}
	}
	for _, p := range catalogPatterns {
		if p.re.Match(b) {
			return p.name
		}
	}
	return ""
}

var (
	secretKeyNames     = []string{"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "id_ecdsa_sk", "id_ed25519_sk"}
	secretHistoryNames = []string{".bash_history", ".zsh_history", ".sh_history", ".ksh_history", ".history", "fish_history"}
	secretCloudSuffix  = []string{".aws/credentials", "aws/credentials", ".azure/accesstokens.json", ".azure/msal_token_cache.json"}
)

// SecretFileKind names the kind of secret-bearing file a path is on the predefined list of push.reject_secret_files
// (BR-REPO-06-005, D3), else "". Matched on the slash-separated path, case-insensitive; names only, no content.
func SecretFileKind(p string) string { // slithub: BR-REPO-06-005
	p = strings.ToLower(p)
	base := path.Base(p)
	for _, s := range secretCloudSuffix {
		if p == s || strings.HasSuffix(p, "/"+s) {
			return "cloud credentials"
		}
	}
	if strings.Contains("/"+p, "/gcloud/") && (base == "application_default_credentials.json" || base == "credentials.db") {
		return "cloud credentials"
	}
	if slices.Contains(secretKeyNames, base) {
		return "SSH private key"
	}
	switch path.Ext(base) {
	case ".pem":
		return "PEM file"
	case ".key":
		return "key file"
	}
	if slices.Contains(secretHistoryNames, base) {
		return "shell history"
	}
	return ""
}
