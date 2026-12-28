// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package branchrule stores what the branch protection rule table of the base cannot (BR-REPO-05-001, -013, -016):
// which rule is the untouched default rule of a repository, and the role, group, app and pull-request-only lists.
package branchrule

import (
	"context"

	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	"gitea.dev/modules/timeutil"

	"xorm.io/builder"
)

// DefaultRule marks the rule a new repository got on its default branch, until a user edits or replaces it.
type DefaultRule struct {
	RepoID      int64              `xorm:"pk"`
	RuleID      int64              `xorm:"UNIQUE NOT NULL"`
	CreatedUnix timeutil.TimeStamp `xorm:"created"`
}

// TableName overrides the xorm default.
func (DefaultRule) TableName() string { return "slithub_default_branch_rule" }

func init() {
	db.RegisterModel(new(DefaultRule))
}

// InsertDefault marks ruleID as the untouched default rule of repoID.
func InsertDefault(ctx context.Context, repoID, ruleID int64) error {
	return db.Insert(ctx, &DefaultRule{RepoID: repoID, RuleID: ruleID})
}

// GetDefault returns the marker of a repository, or nil.
func GetDefault(ctx context.Context, repoID int64) (*DefaultRule, error) {
	d, has, err := db.Get[DefaultRule](ctx, builder.Eq{"repo_id": repoID})
	if err != nil || !has {
		return nil, err
	}
	return d, nil
}

// DeleteDefaultByRule drops the marker of a rule; the rule becomes an ordinary one.
func DeleteDefaultByRule(ctx context.Context, ruleID int64) error {
	_, err := db.GetEngine(ctx).Where("rule_id = ?", ruleID).Delete(new(DefaultRule))
	return err
}

// DeleteByRepo drops the marker of a purged repository.
func DeleteByRepo(ctx context.Context, repoID int64) error {
	_, err := db.GetEngine(ctx).Where("repo_id = ?", repoID).Delete(new(DefaultRule))
	return err
}

// IsDefault reports whether rule is its repository's untouched default rule.
func IsDefault(ctx context.Context, rule *git_model.ProtectedBranch) (bool, error) {
	if rule == nil {
		return false, nil
	}
	d, err := GetDefault(ctx, rule.RepoID)
	if err != nil || d == nil {
		return false, err
	}
	return d.RuleID == rule.ID, nil
}

// GuardedRule returns the rule that makes branch a privileged ref (secrets, protected variables and runners, pipeline
// run right): the first matching rule, unless it is the untouched default rule, which grants nothing (R-21).
func GuardedRule(ctx context.Context, repoID int64, branch string) (*git_model.ProtectedBranch, error) {
	rule, err := git_model.GetFirstMatchProtectedBranchRule(ctx, repoID, branch)
	if err != nil || rule == nil {
		return nil, err
	}
	def, err := IsDefault(ctx, rule)
	if err != nil || def {
		return nil, err
	}
	return rule, nil
}

// GuardedBranch is GuardedRule as a yes or no.
func GuardedBranch(ctx context.Context, repoID int64, branch string) (bool, error) {
	rule, err := GuardedRule(ctx, repoID, branch)
	return rule != nil, err
}
