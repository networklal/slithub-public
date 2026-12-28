// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package refname applies the published branch and tag name rules (contract W18-REPO03a D4 to D6,
// BR-REPO-03-004). It is a leaf package: standard library, modules/git and modules/util only.
package refname

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"gitea.dev/modules/git"
	"gitea.dev/modules/util"
)

// Rule is one published naming rule. TagsOnly rules apply to tag names only.
type Rule struct {
	Text     string
	TagsOnly bool
}

const (
	ruleSpaces = "a name must not contain spaces"
	ruleFormat = "a name must follow Git's ref name format: no ~ ^ : ? * [ \\ .. @{ // or control characters, no leading / or ., no trailing / or . or .lock"
	ruleRefs   = "a name must not begin with refs/"
	ruleDash   = "a tag name must not begin with -"
	ruleHex40  = "a name of 40 hexadecimal characters looks like an object ID"
	ruleHex64  = "a tag name of 64 hexadecimal characters looks like a SHA-256 object ID"
)

var (
	hex40 = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)
	hex64 = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
)

// Published returns the rules in check order.
func Published() []Rule {
	return []Rule{
		{Text: ruleSpaces},
		{Text: ruleFormat},
		{Text: ruleRefs},
		{Text: ruleDash, TagsOnly: true},
		{Text: ruleHex40},
		{Text: ruleHex64, TagsOnly: true},
	}
}

// ErrNameRule is returned for a name that breaks a rule.
type ErrNameRule struct {
	Kind, Name, Rule string
}

func (e *ErrNameRule) Error() string {
	return fmt.Sprintf("%s name %q breaks the naming rule: %s", e.Kind, e.Name, e.Rule)
}

func (e *ErrNameRule) Unwrap() error { return util.ErrInvalidArgument }

// IsErrNameRule reports whether err is or wraps an ErrNameRule.
func IsErrNameRule(err error) bool {
	var e *ErrNameRule
	return errors.As(err, &e)
}

func check(kind, name string, tag bool) error {
	rule := ""
	switch {
	case strings.Contains(name, " "):
		rule = ruleSpaces
	case !git.IsValidRefPattern(name):
		rule = ruleFormat
	case strings.HasPrefix(name, "refs/"):
		rule = ruleRefs
	case tag && strings.HasPrefix(name, "-"):
		rule = ruleDash
	case hex40.MatchString(name):
		rule = ruleHex40
	case tag && hex64.MatchString(name):
		rule = ruleHex64
	}
	if rule == "" {
		return nil
	}
	return &ErrNameRule{Kind: kind, Name: name, Rule: rule}
}

// CheckBranch returns an *ErrNameRule when the branch name breaks a rule.
func CheckBranch(name string) error { return check("branch", name, false) }

// CheckTag returns an *ErrNameRule when the tag name breaks a rule.
func CheckTag(name string) error { return check("tag", name, true) }

func allZero(id string) bool {
	return id != "" && strings.Trim(id, "0") == ""
}

// Refusal returns the pre-receive refusal text for a push that creates a branch or tag whose name breaks a rule, else "".
// Wiki pushes, updates, deletions and other ref kinds are not refused.
func Refusal(isWiki bool, oldID, newID string, ref git.RefName) string {
	if isWiki || !allZero(oldID) || newID == "" || allZero(newID) {
		return ""
	}
	var err error
	switch {
	case ref.IsBranch():
		err = CheckBranch(ref.BranchName())
	case ref.IsTag():
		err = CheckTag(ref.TagName())
	default:
		return ""
	}
	if err == nil {
		return ""
	}
	return "Push refused: " + err.Error()
}
