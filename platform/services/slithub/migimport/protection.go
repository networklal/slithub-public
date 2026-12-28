// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package migimport // slithub: BR-MIG-01-007

import (
	"context"
	"slices"

	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/glob"
	"gitea.dev/modules/util"
	slithub_audit "gitea.dev/services/slithub/audit"
)

// SourceUser is a user named by a restriction of the source.
type SourceUser struct {
	ID    int64
	Login string
}

// SourceProtection is the protection of one branch of the source.
type SourceProtection struct {
	Branch     string
	Unreadable bool // the source refused the details: the strict rule

	Reviews                  bool
	Approvals                int64
	DismissStale, CodeOwners bool
	Checks, UpToDate         bool
	Contexts                 []string
	Restricted               bool
	Users                    []SourceUser
	ForcePush, Signatures    bool
	BindAdmins, Locked       bool

	UserIDs []int64 // the accounts of Users that may be listed, filled after the memberships
}

func requireAdmin(ctx context.Context, doer *user_model.User, repo *repo_model.Repository) error {
	perm, err := access_model.GetIndividualUserRepoPermission(ctx, repo, doer)
	if err != nil {
		return err
	}
	if !perm.IsAdmin() {
		return util.NewPermissionDeniedErrorf("the importing user does not administer the repository")
	}
	return nil
}

// ruleName is the rule that matches exactly this branch.
func ruleName(branch string) string { return glob.QuoteMeta(branch) }

func applySource(rule *git_model.ProtectedBranch, s SourceProtection) {
	if s.Unreadable {
		rule.CanPush, rule.BlockOnRejectedReviews = false, true
		return
	}
	// every mapped field is set: a retried import reuses the rule, and the source may require less by now
	rule.CanPush = !s.Reviews && !s.Checks && !s.Locked
	rule.RequiredApprovals, rule.DismissStaleApprovals = s.Approvals, s.DismissStale
	rule.BlockOnCodeownerReviews, rule.BlockOnRejectedReviews = s.CodeOwners, s.Reviews
	// an empty list with the check on would demand every reported status
	rule.EnableStatusCheck = len(s.Contexts) > 0
	rule.StatusCheckContexts = nil
	for _, c := range s.Contexts { // contexts are compiled as globs, and one that does not compile is dropped
		rule.StatusCheckContexts = append(rule.StatusCheckContexts, glob.QuoteMeta(c))
	}
	rule.BlockOnOutdatedBranch = s.UpToDate
	// without the switch an empty list lets every writer merge
	rule.EnableWhitelist, rule.EnableMergeWhitelist = s.Restricted, s.Restricted || s.Locked
	rule.CanForcePush, rule.RequireSignedCommits, rule.BlockAdminMergeOverride = s.ForcePush, s.Signatures, s.BindAdmins
}

// saveRule writes the rule with the given push and merge users, keeps every other list, and records a change.
func saveRule(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, rule *git_model.ProtectedBranch, push, merge []int64) error {
	return slithub_audit.ChangeRule(ctx, doer, repo, rule, func(ctx context.Context) error { // slithub: BR-GOV-02-001
		return git_model.UpdateProtectBranch(ctx, repo, rule, git_model.WhitelistOptions{
			UserIDs: push, MergeUserIDs: merge, TeamIDs: rule.WhitelistTeamIDs, MergeTeamIDs: rule.MergeWhitelistTeamIDs,
			ForcePushUserIDs: rule.ForcePushAllowlistUserIDs, ForcePushTeamIDs: rule.ForcePushAllowlistTeamIDs,
			ApprovalsUserIDs: rule.ApprovalsWhitelistUserIDs, ApprovalsTeamIDs: rule.ApprovalsWhitelistTeamIDs,
			BypassUserIDs: rule.BypassAllowlistUserIDs, BypassTeamIDs: rule.BypassAllowlistTeamIDs,
		})
	}) // slithub: BR-GOV-02-001
}

// ImportProtection writes one rule per source branch with empty user lists, as doer, who must administer the
// repository. A retried import changes the rule it made before.
func ImportProtection(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, sources []SourceProtection) error {
	if err := requireAdmin(ctx, doer, repo); err != nil {
		return err
	}
	for _, s := range sources {
		if err := db.WithTx(ctx, func(ctx context.Context) error {
			rule, err := git_model.GetProtectedBranchRuleByName(ctx, repo.ID, ruleName(s.Branch))
			if err != nil {
				return err
			}
			if rule == nil {
				rule = &git_model.ProtectedBranch{RepoID: repo.ID, RuleName: ruleName(s.Branch)}
			}
			applySource(rule, s)
			return saveRule(ctx, doer, repo, rule, nil, nil)
		}); err != nil {
			return err
		}
	}
	return nil
}

// ImportProtectionUsers adds the listed accounts that can write to the push and merge lists of the restricted rules.
func ImportProtectionUsers(ctx context.Context, doer *user_model.User, repo *repo_model.Repository, sources []SourceProtection) error {
	if err := requireAdmin(ctx, doer, repo); err != nil {
		return err
	}
	for _, s := range sources {
		if !s.Restricted || s.Locked || s.Unreadable || len(s.UserIDs) == 0 {
			continue
		}
		if err := db.WithTx(ctx, func(ctx context.Context) error {
			rule, err := git_model.GetProtectedBranchRuleByName(ctx, repo.ID, ruleName(s.Branch))
			if err != nil || rule == nil {
				return err
			}
			with := func(list []int64) []int64 {
				out := append(slices.Clone(list), s.UserIDs...)
				slices.Sort(out)
				return slices.Compact(out)
			}
			return saveRule(ctx, doer, repo, rule, with(rule.WhitelistUserIDs), with(rule.MergeWhitelistUserIDs))
		}); err != nil {
			return err
		}
	}
	return nil
}
