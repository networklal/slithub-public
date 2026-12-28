// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

// Package branchrule holds what slithub adds to branch protection rules: the default rule of a new repository
// (BR-REPO-05-001), the role, group, app and bypass lists (BR-REPO-05-013, -016) and the bypass records.
package branchrule

import (
	"context"
	"fmt"
	"slices"
	"strings"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	repo_model "gitea.dev/models/repo"
	branchrule_model "gitea.dev/models/slithub/branchrule"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/setting"
	"gitea.dev/modules/util"
	"gitea.dev/services/audit"
	notify_service "gitea.dev/services/notify"
	slithub_audit "gitea.dev/services/slithub/audit"
)

func init() {
	notify_service.RegisterNotifier(new(notifier))
}

// notifier protects the default branch of every new repository and moves the untouched rule with a default change.
// shortcut: runs after the creation commit, fail open with a log line, as the pushrule notifier (contract 5.1).
type notifier struct {
	notify_service.NullNotifier
}

func protectNew(ctx context.Context, doer *user_model.User, repo *repo_model.Repository) {
	if err := ProtectDefault(ctx, doer, repo); err != nil {
		log.Error("branch rules: protect the default branch of %s: %v", repo.FullName(), err)
	}
}

func (*notifier) CreateRepository(ctx context.Context, doer, _ *user_model.User, repo *repo_model.Repository) {
	protectNew(ctx, doer, repo)
}

func (*notifier) AdoptRepository(ctx context.Context, doer, _ *user_model.User, repo *repo_model.Repository) {
	protectNew(ctx, doer, repo)
}

func (*notifier) ForkRepository(ctx context.Context, doer *user_model.User, _, repo *repo_model.Repository) {
	protectNew(ctx, doer, repo)
}

func (*notifier) MigrateRepository(ctx context.Context, doer, _ *user_model.User, repo *repo_model.Repository) {
	protectNew(ctx, doer, repo)
}

func (*notifier) ChangeDefaultBranch(ctx context.Context, repo *repo_model.Repository) {
	if err := FollowDefault(ctx, audit.DoerFromContext(ctx), repo.ID); err != nil {
		log.Error("branch rules: follow the default branch of %s: %v", repo.FullName(), err)
	}
}

// defaultName is the effective default branch: a repository generated without git content has none yet (R-23).
func defaultName(repo *repo_model.Repository) string {
	return util.IfZero(repo.DefaultBranch, setting.Repository.DefaultBranch)
}

func recordRule(ctx context.Context, doer *user_model.User, action audit_model.Action, repo *repo_model.Repository, before, after, rule string) error {
	side := func(name string) any {
		if name == "" {
			return nil
		}
		return map[string]any{"rule": name}
	}
	return slithub_audit.RecordTxWith(ctx, doer, action, audit.ScopeFromRepository(repo), side(before), side(after), map[string]any{"rule": rule})
}

// ProtectDefault puts the default rule on the default branch: writers push, nobody force-pushes or deletes (R-3).
// Nothing happens for an archived repository or when a rule already matches the branch.
func ProtectDefault(ctx context.Context, doer *user_model.User, repo *repo_model.Repository) error {
	if repo.IsArchived {
		return nil
	}
	name := defaultName(repo)
	if rule, err := git_model.GetFirstMatchProtectedBranchRule(ctx, repo.ID, name); err != nil || rule != nil {
		return err
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		rule := &git_model.ProtectedBranch{RepoID: repo.ID, RuleName: name, CanPush: true}
		if err := git_model.UpdateProtectBranch(ctx, repo, rule, git_model.WhitelistOptions{}); err != nil {
			return fmt.Errorf("UpdateProtectBranch: %w", err)
		}
		if err := branchrule_model.InsertDefault(ctx, repo.ID, rule.ID); err != nil {
			return err
		}
		return recordRule(ctx, doer, audit_model.RepositoryBranchProtectionAdd, repo, "", name, name)
	})
}

// defaultRule returns the untouched default rule of a repository, or nil.
func defaultRule(ctx context.Context, repoID int64) (*git_model.ProtectedBranch, error) {
	d, err := branchrule_model.GetDefault(ctx, repoID)
	if err != nil || d == nil {
		return nil, err
	}
	return git_model.GetProtectedBranchRuleByID(ctx, repoID, d.RuleID)
}

func removeDefault(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, rule *git_model.ProtectedBranch) error {
	if err := git_model.DeleteProtectedBranch(ctx, repo, rule.ID); err != nil {
		return fmt.Errorf("DeleteProtectedBranch: %w", err)
	}
	if err := branchrule_model.DeleteDefaultByRule(ctx, rule.ID); err != nil {
		return err
	}
	return recordRule(ctx, doer, audit_model.RepositoryBranchProtectionRemove, repo, rule.RuleName, "", rule.RuleName)
}

// Yield removes the untouched default rule before a user's rule named ruleName is saved, when that rule takes its
// place: the same name, or a match of the default branch while the default rule still guards that branch (D3, A-386
// item 4). savedRuleID is the rule being saved; saving the default rule itself is an adoption, not a yield.
func Yield(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, ruleName string, savedRuleID int64) error {
	rule, err := defaultRule(ctx, repo.ID)
	if err != nil || rule == nil || rule.ID == savedRuleID {
		return err
	}
	name := defaultName(repo)
	if !strings.EqualFold(rule.RuleName, ruleName) &&
		(!strings.EqualFold(rule.RuleName, name) || !(&git_model.ProtectedBranch{RuleName: ruleName}).Match(name)) {
		return nil
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		return removeDefault(ctx, doer, repo, rule)
	})
}

// Adopt turns the default rule into an ordinary rule once a user edits or deletes it.
func Adopt(ctx context.Context, ruleID int64) error {
	return branchrule_model.DeleteDefaultByRule(ctx, ruleID)
}

// YieldRenamed removes the untouched default rule that a rename of the default branch moved onto a name another rule
// matches: as the exact-name rule it would win over that rule (D3).
func YieldRenamed(ctx context.Context, doer *user_model.User, repo *repo_model.Repository) error {
	rule, err := defaultRule(ctx, repo.ID)
	name := defaultName(repo)
	if err != nil || rule == nil || !strings.EqualFold(rule.RuleName, name) {
		return err
	}
	rules, err := git_model.FindRepoProtectedBranchRules(ctx, repo.ID)
	if err != nil || !slices.ContainsFunc(rules, func(r *git_model.ProtectedBranch) bool { return r.ID != rule.ID && r.Match(name) }) {
		return err
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		return removeDefault(ctx, doer, repo, rule)
	})
}

// FollowDefault moves the untouched default rule to the current default branch (D13): the first push or commit into an
// empty repository, or a default branch change. It reloads the repository, whose columns callers write through copies.
func FollowDefault(ctx context.Context, doer *user_model.User, repoID int64) error {
	repo, err := repo_model.GetRepositoryByID(ctx, repoID)
	if err != nil {
		return err
	}
	if repo.IsArchived {
		return nil
	}
	rule, err := defaultRule(ctx, repoID)
	if err != nil || rule == nil || strings.EqualFold(rule.RuleName, defaultName(repo)) {
		return err
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		if err := removeDefault(ctx, doer, repo, rule); err != nil {
			return err
		}
		return ProtectDefault(ctx, doer, repo)
	})
}
