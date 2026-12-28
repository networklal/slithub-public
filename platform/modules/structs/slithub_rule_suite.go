// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package structs // slithub: BR-REPO-05-030

import "time"

// SlithubRuleSuiteActor is the account that pushed; -2 is the Actions bot, -3 a deploy key, -1 an erased or deleted account.
type SlithubRuleSuiteActor struct {
	ID    int64  `json:"id"`
	Login string `json:"login"`
}

// SlithubRuleSuiteRepo names the repository of a rule suite.
type SlithubRuleSuiteRepo struct {
	ID       int64  `json:"id"`
	FullName string `json:"full_name"`
}

// SlithubRuleSource names the rule that was evaluated.
type SlithubRuleSource struct {
	Type string `json:"type"`
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

// SlithubRuleEvaluation is the verdict of one rule.
type SlithubRuleEvaluation struct {
	RuleSource SlithubRuleSource `json:"rule_source"`
	Result     string            `json:"result"`
}

// SlithubRuleSuite is the evaluation of the rules matching one ref update (BR-REPO-05-030).
type SlithubRuleSuite struct {
	ID        int64                 `json:"id"`
	Ref       string                `json:"ref"`
	BeforeSHA string                `json:"before_sha"`
	AfterSHA  string                `json:"after_sha"`
	Actor     SlithubRuleSuiteActor `json:"actor"`
	// swagger:strfmt date-time
	PushedAt        time.Time               `json:"pushed_at"`
	Result          string                  `json:"result"`
	Repository      SlithubRuleSuiteRepo    `json:"repository"`
	RuleEvaluations []SlithubRuleEvaluation `json:"rule_evaluations"`
}
