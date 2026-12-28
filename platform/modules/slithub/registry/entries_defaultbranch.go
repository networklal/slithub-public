// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

import (
	"errors"
	"regexp"
	"strings"

	"gitea.dev/modules/setting"
)

// KeyRepoDefaultBranch is the initial default branch of new repositories (BR-REPO-03-011).
const KeyRepoDefaultBranch = "repo.default_branch"

// copy of modules/git/ref.go refNamePatternInvalid: modules/git imports this package through httplib and contenthost; TestCheckAgreesWithRefname keeps the two equal
var refPatternInvalid = regexp.MustCompile(
	`[\000-\037\177 \\~^:?*[]|` +
		`(?:^[/.])|` +
		`(?:/\.)|` +
		`(?:\.lock$)|(?:\.lock/)|` +
		`(?:\.\.)|` +
		`(?://)|` +
		`(?:@{)|` +
		`(?:[/.]$)|` +
		`(?:^@$)`)

var branchHex40 = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)

// CheckBranchName applies the branch naming rules to a configured default branch name.
func CheckBranchName(name string) error {
	switch {
	case name == "":
		return errors.New("rule required: a branch name is required")
	case len(name) > 100: // MaxSize(100) of CreateRepoOption.DefaultBranch
		return errors.New("rule max: a branch name has at most 100 characters")
	case strings.Contains(name, " "):
		return errors.New("rule branch_name: a name must not contain spaces")
	case refPatternInvalid.MatchString(name):
		return errors.New("rule branch_name: a name must follow Git's ref name format: no ~ ^ : ? * [ \\ .. @{ // or control characters, no leading / or ., no trailing / or . or .lock")
	case strings.HasPrefix(name, "refs/"):
		return errors.New("rule branch_name: a name must not begin with refs/")
	case branchHex40.MatchString(name):
		return errors.New("rule branch_name: a name of 40 hexadecimal characters looks like an object ID")
	}
	return nil
}

func init() {
	register(&Entry{
		Key: KeyRepoDefaultBranch, Kind: KindValue, Type: TypeString,
		Description: "Initial default branch name of new repositories; the instance administrator may lock it (BR-REPO-03-011).",
		Default:     func() any { return setting.Repository.DefaultBranch },
		IniKey:      "[repository] DEFAULT_BRANCH",
		Check:       func(v any) error { return CheckBranchName(v.(string)) },
		Scopes:      []ScopeKind{ScopeInstance, ScopeOrg}, Lockable: true,
	})
}
