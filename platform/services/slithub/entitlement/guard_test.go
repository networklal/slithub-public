// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package entitlement

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	auth_model "gitea.dev/models/auth"
	"gitea.dev/modules/auth/pam"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func catalogKeys() map[string]bool {
	keys := map[string]bool{}
	for _, e := range catalog {
		keys[e.Key] = true
	}
	return keys
}

// sourceKeys maps every sign-in source type to its catalog key (contract X10a section 4.3).
var sourceKeys = map[auth_model.Type]string{
	auth_model.LDAP:   "auth.ldap",
	auth_model.DLDAP:  "auth.ldap",
	auth_model.SMTP:   "auth.smtp",
	auth_model.OAuth2: "auth.oidc",
	auth_model.SAML:   "auth.saml",
	auth_model.PAM:    "auth.pam",
	auth_model.SSPI:   "auth.sspi",
}

func TestCatalogCoversSignInSources(t *testing.T) {
	keys := catalogKeys()
	for typ, name := range auth_model.Names {
		if (typ == auth_model.PAM && !pam.Supported) || (typ == auth_model.SSPI && runtime.GOOS != "windows") {
			continue
		}
		key, ok := sourceKeys[typ]
		if assert.True(t, ok, "sign-in source type %s has no catalog key mapping", name) {
			assert.True(t, keys[key], "sign-in source type %s: catalog has no key %s", name, key)
		}
	}
}

// rowKeys maps every requirement row tagged on a route line of routers/api/v1/api.go and routers/web/web.go to its
// catalog key (contract X11a section 4.5).
var rowKeys = map[string]string{
	"BR-PLANS-01-011": "repo.actions", // slithub: BR-PLANS-01-011
	"BR-CR-01-003":    "repo.pulls",   // slithub: BR-CR-01-003
	"BR-PLANS-01-014": "instance.company_links",
	"BR-ADMIN-01-012": "admin.identity_policy",
	"BR-ADMIN-01-020": "admin.identity_policy",
	"BR-IAM-06-016":   "admin.identity_policy",
	"BR-IAM-06-018":   "admin.admin_mode",
	"BR-ADMIN-03-011": "admin.instance_policies",
	"BR-ADMIN-03-042": "admin.instance_policies",
	"BR-ADMIN-04-009": "admin.operations_docs",
	"BR-ADMIN-06-007": "admin.backup",
	"BR-MIG-01-001":   "repo.migrations",
	"BR-MIG-01-007":   "repo.migrations", // slithub: BR-MIG-01-007
	"BR-MIG-04-001":   "repo.migrations", // slithub: BR-MIG-04-001
	"BR-MIG-04-007":   "repo.migrations", // slithub: BR-MIG-04-007
	"BR-MIG-04-008":   "repo.migrations", // slithub: BR-MIG-04-008
	"BR-MIG-04-009":   "repo.migrations", // slithub: BR-MIG-04-009
	"BR-MIG-01-013":   "repo.migrations",
	"BR-ADMIN-06-010": "admin.backup",
	"BR-ADMIN-07-003": "admin.logs",
	"BR-ADMIN-07-004": "admin.log_forwarding",
	"BR-ADMIN-08-003": "admin.security",
	"BR-CR-03-005":    "repo.reviews", // slithub: BR-CR-03-005
	"BR-ADMIN-08-005": "admin.security",
	"BR-ADMIN-08-001": "admin.security", // slithub: BR-ADMIN-08-001
	"BR-ADMIN-08-011": "admin.security",
	"BR-REPO-05-030":  "repo.branch_protection",
	"BR-API-04-001":   "apps.installable",
	"BR-API-04-002":   "apps.installable",
	"BR-API-04-005":   "apps.installable",
	"BR-API-04-007":   "apps.installable",
	"BR-API-04-009":   "auth.oauth_provider",
	"BR-API-04-013":   "auth.oauth_provider",
	"BR-API-04-028":   "auth.oauth_provider",
	"BR-CR-01-021":    "repo.pulls",
	"BR-CR-01-023":    "repo.pulls",
	"BR-CR-02-001":    "repo.pulls",
	"BR-CR-02-005":    "repo.pulls",
	"BR-CR-05-025":    "repo.pulls",
	"BR-CR-05-017":    "repo.pulls",
	"BR-CR-05-019":    "repo.pulls",
	"BR-CR-09-001":    "repo.pulls",
	"BR-CR-02-012":    "repo.pulls",
	"BR-CR-02-019":    "repo.pulls",
	"BR-CR-04-008":    "repo.reviews",
	"BR-CR-04-017":    "repo.reviews",
	"BR-CR-04-020":    "repo.reviews",
	"BR-GOV-02-001":   "audit.log",
	"BR-GOV-02-002":   "audit.log",
	"BR-GOV-02-004":   "audit.log",
	"BR-GOV-02-005":   "audit.log",
	"BR-GOV-02-006":   "audit.log",
	"BR-GOV-02-007":   "audit.log",
	"BR-GOV-02-008":   "user.service_accounts",
	"BR-GOV-02-016":   "audit.log",
	"BR-GOV-02-018":   "audit.log",
	"BR-GOV-02-021":   "audit.stream",
	"BR-IAM-01-010":   "auth.reauth",
	"BR-IAM-01-018":   "user.sessions",
	"BR-IAM-01-028":   "user.sessions",
	"BR-IAM-01-023":   "user.two_factor",
	"BR-IAM-01-024":   "user.two_factor",
	"BR-IAM-01-025":   "user.two_factor",
	"BR-IAM-03-001":   "auth.saml",
	"BR-IAM-03-003":   "auth.saml",
	"BR-IAM-03-007":   "auth.sso_enforcement",
	"BR-IAM-03-008":   "auth.sso_enforcement",
	"BR-IAM-03-015":   "auth.scim",
	"BR-IAM-03-018":   "auth.scim",
	"BR-IAM-04-001":   "org.roles",
	"BR-IAM-04-003":   "repo.security_alerts",
	"BR-IAM-04-005":   "org.roles",
	"BR-IAM-04-006":   "org.roles",
	"BR-IAM-04-008":   "repo.collaborators",
	"BR-IAM-04-009":   "repo.security_alerts",
	"BR-IAM-04-013":   "org.roles",
	"BR-IAM-04-016":   "org.roles",
	"BR-IAM-04-017":   "org.roles",
	"BR-IAM-04-024":   "repo.collaborators",
	"BR-IAM-04-026":   "admin.user_classes",
	"BR-IAM-04-027":   "org.teams",
	"BR-IAM-04-028":   "org.teams",
	"BR-IAM-05-003":   "user.access_tokens",
	"BR-IAM-05-005":   "user.access_tokens",
	"BR-IAM-05-007":   "user.access_tokens",
	"BR-IAM-05-008":   "admin.token_policy",
	"BR-IAM-05-013":   "org.resource_tokens",
	"BR-IAM-05-029":   "user.service_accounts",
	"BR-IAM-06-027":   "admin.credentials",
	"BR-IAM-06-030":   "admin.credentials",
	"BR-ORG-01-001":   "org.organizations",
	"BR-ORG-02-012":   "org.organizations",
	"BR-ORG-02-005":   "org.sharing",
	"BR-ORG-02-027":   "org.sharing",
	"BR-ORG-01-013":   "org.subgroups",
	"BR-IAM-03-023":   "auth.sso_enforcement", // account recovery routes (contract S46), mapped by A-225
	"BR-ORG-04-018":   "org.organizations",    // IP allow lists of organisations (contract S47)
	"BR-IAM-05-020":   "repo.deploy_keys",     // deploy tokens (contract S43); missing at 586c79b4d5, found by the S47 test run
	"BR-ORG-01-034":   "org.subgroups",        // group ownership transfer (contract S44); missing at 586c79b4d5, found by the S47 test run
	"BR-ORG-01-028":   "org.deletion",
	"BR-ORG-01-029":   "org.deletion",
	"BR-ORG-01-030":   "org.deletion",
	"BR-ORG-03-005":   "repo.deletion",
	"BR-ORG-03-008":   "org.ci_policies", // route row of X13 (web.go), left unmapped at b9d810c04c
	"BR-PLANS-01-001": "instance.features",
	"BR-PLANS-01-013": "audit.log",
	"BR-PLANS-06-005": "admin.limits",
	"BR-PLANS-06-031": "admin.limits",
	"BR-PLANS-06-010": "repo.actions",
	"BR-PLANS-06-015": "repo.actions",
	"BR-REPO-01-028":  "repo.deletion",
	"BR-REPO-01-029":  "repo.code", // slithub: BR-REPO-01-029
	"BR-REPO-01-041":  "repo.code", // slithub: BR-REPO-01-041
	"BR-REPO-07-002":  "repo.lfs",  // slithub: BR-REPO-07-002
	"BR-REPO-02-051":  "repo.code",
	"BR-REPO-02-052":  "repo.code",
	"BR-REPO-02-053":  "repo.code",
	"BR-REPO-03-040":  "repo.code",
	"BR-REPO-03-011":  "repo.policies",
	"BR-REPO-03-029":  "repo.mirrors",
	"BR-REPO-06-001":  "repo.push_rules",
	"BR-REPO-06-005":  "repo.push_rules",

	// slithub: BR-SEARCH-04-001, BR-SEARCH-05-003, BR-SEARCH-04-027, BR-SEARCH-04-029
	"BR-SEARCH-04-001": "repo.code",
	"BR-SEARCH-05-003": "repo.code_search",
	"BR-SEARCH-04-027": "user.notifications",
	"BR-SEARCH-04-029": "user.notifications",

	// slithub: BR-COLLAB-03-021, BR-COLLAB-03-023
	"BR-COLLAB-02-001": "repo.issues",
	"BR-COLLAB-03-021": "user.snippets",
	"BR-COLLAB-03-023": "user.snippets",

	"BR-IAM-05-001": "user.access_tokens", // contract S39 (credential_types)
	"BR-IAM-05-016": "repo.actions",       // contract S39 (runner authentication tokens)
	"BR-IAM-06-029": "auth.sso_enforcement",
	"BR-IAM-05-015": "auth.oauth_provider", // contract S42
	"BR-IAM-06-026": "auth.oauth_provider", // contract S42

	"BR-SEARCH-01-001": "repo.code_search", // slithub: BR-SEARCH-01-001
}

var (
	routeLineRe = regexp.MustCompile(`^\s*(m|routes)\.(Get|Post|Put|Patch|Delete|Combo|Group|Methods|Any)\(.*// slithub: (.*)$`)
	rowRe       = regexp.MustCompile(`BR-[A-Z]+-[0-9]+-[0-9]+`)
)

func TestCatalogCoversRouteRows(t *testing.T) {
	keys := catalogKeys()
	for _, file := range []string{
		filepath.Join("..", "..", "..", "routers", "api", "v1", "api.go"),
		filepath.Join("..", "..", "..", "routers", "web", "web.go"),
	} {
		src, err := os.ReadFile(file)
		require.NoError(t, err)
		found := 0
		for line := range strings.SplitSeq(string(src), "\n") {
			m := routeLineRe.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			for _, row := range rowRe.FindAllString(m[3], -1) {
				found++
				key, ok := rowKeys[row]
				if assert.True(t, ok, "row %s of %s has no catalog key mapping", row, file) {
					assert.True(t, keys[key], "row %s of %s: catalog has no key %s", row, file, key)
				}
			}
		}
		assert.Positive(t, found, "no requirement row found on a route line of %s", file)
	}
}
