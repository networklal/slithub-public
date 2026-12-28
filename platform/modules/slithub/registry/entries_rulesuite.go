// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

// KeyRepoRuleSuitesKept is the retention of rule-suite rows per repository (contract W18-REPO05b D10, BR-REPO-05-030).
const KeyRepoRuleSuitesKept = "repo.rule_suites_kept"

func init() {
	register(instanceLimit(KeyRepoRuleSuitesKept, "rows", "Rule-suite rows kept per repository (BR-REPO-05-030).", 10000, 100, 1000000))
}
