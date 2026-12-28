// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package approval

import (
	"context"
	"errors"
	"strings"

	audit_model "gitea.dev/models/audit"
	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	approval_model "gitea.dev/models/slithub/approval"
	mergerule_model "gitea.dev/models/slithub/mergerule"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/timeutil"
	"gitea.dev/services/audit"
	issue_service "gitea.dev/services/issue"
	pull_service "gitea.dev/services/pull"
	slithub_audit "gitea.dev/services/slithub/audit"
)

// ActionMergeOverride is recorded once per merge past unmet review requirements (R7, R8).
var ActionMergeOverride = audit_model.Define("merge_override", "Merged a change request past unmet review requirements.")

// Reason keys (D4); the locale key of a reason is "slithub.approval.reason_<key>".
const (
	ReasonStatusChecks     = "status_checks"
	ReasonApprovals        = "approvals"
	ReasonApprovalRules    = "approval_rules"
	ReasonChangesRequested = "changes_requested"
	ReasonReviewRequests   = "review_requests"
	ReasonOutdatedBranch   = "outdated_branch"
	ReasonCodeOwners       = "code_owners"
	ReasonProtectedFiles   = "protected_files"
	ReasonOther            = "other"
)

// Unmet lists the reason keys of every unmet requirement of the matching branch protection rule, in the order of
// the check; empty when the change request is ready (D3).
func Unmet(ctx context.Context, pr *issues_model.PullRequest) ([]string, error) {
	err := pull_service.CheckPullBranchProtections(ctx, pr, false)
	if err == nil {
		return nil, nil
	}
	if !errors.Is(err, pull_service.ErrNotReadyToMerge) {
		return nil, err
	}
	pb, err := git_model.GetFirstMatchProtectedBranchRule(ctx, pr.BaseRepoID, pr.BaseBranch)
	if err != nil {
		return nil, err
	}
	if pb == nil {
		return []string{ReasonOther}, nil
	}
	var reasons []string
	if pass, err := pull_service.IsPullCommitStatusPass(ctx, pr); err != nil {
		return nil, err
	} else if !pass {
		reasons = append(reasons, ReasonStatusChecks)
	}
	if !issues_model.HasEnoughApprovals(ctx, pb, pr) {
		reasons = append(reasons, ReasonApprovals)
	}
	rules, err := mergerule_model.Evaluate(ctx, pb, pr)
	if err != nil {
		return nil, err
	}
	if !rules.Met() {
		reasons = append(reasons, ReasonApprovalRules)
	}
	if issues_model.MergeBlockedByRejectedReview(ctx, pb, pr) || len(rules.ChangesRequested) > 0 {
		reasons = append(reasons, ReasonChangesRequested)
	}
	if issues_model.MergeBlockedByOfficialReviewRequests(ctx, pb, pr) {
		reasons = append(reasons, ReasonReviewRequests)
	}
	if issues_model.MergeBlockedByOutdatedBranch(pb, pr) {
		reasons = append(reasons, ReasonOutdatedBranch)
	}
	if !issue_service.HasAllRequiredCodeownerReviews(ctx, pb, pr) {
		reasons = append(reasons, ReasonCodeOwners)
	}
	if pb.MergeBlockedByProtectedFiles(pr.ChangedProtectedFiles) {
		reasons = append(reasons, ReasonProtectedFiles)
	}
	if len(reasons) == 0 {
		reasons = append(reasons, ReasonOther)
	}
	return reasons, nil
}

// Detect returns the unmet requirements a forced general merge would pass; nil for any other merge (RA-4).
func Detect(ctx context.Context, pr *issues_model.PullRequest, forceMerge bool, checkType pull_service.MergeCheckType) ([]string, error) {
	if !forceMerge || checkType != pull_service.MergeCheckTypeGeneral {
		return nil, nil
	}
	return Unmet(ctx, pr)
}

// Record writes the override row and the audit event in one transaction; nothing for an empty reason list (RA-6).
func Record(ctx context.Context, doer *user_model.User, pr *issues_model.PullRequest, reasons []string) error {
	if len(reasons) == 0 {
		return nil
	}
	ctx = context.WithoutCancel(ctx) // the merge has committed; a client disconnect must not lose the record (SEC-W18e)
	if err := pr.LoadBaseRepo(ctx); err != nil {
		return err
	}
	return db.WithTx(ctx, func(ctx context.Context) error {
		if err := approval_model.InsertMergeOverride(ctx, &approval_model.MergeOverride{
			IssueID: pr.IssueID, RepoID: pr.BaseRepoID, DoerID: doer.ID, Reasons: strings.Join(reasons, ","),
		}); err != nil {
			return err
		}
		return slithub_audit.RecordTx(ctx, doer, ActionMergeOverride, audit.ScopeFromRepository(pr.BaseRepo), nil,
			map[string]any{"pull": pr.Index, "reasons": reasons})
	})
}

// OverrideView is the timeline entry of an override.
type OverrideView struct {
	Doer    *user_model.User
	Reasons []string // locale keys
	Created timeutil.TimeStamp
}

// ForIssue returns the override entry of a merged change request, or nil.
func ForIssue(ctx context.Context, issue *issues_model.Issue) (*OverrideView, error) {
	if !issue.IsPull {
		return nil, nil
	}
	if err := issue.LoadPullRequest(ctx); err != nil {
		return nil, err
	}
	if !issue.PullRequest.HasMerged {
		return nil, nil
	}
	o, err := approval_model.GetMergeOverride(ctx, issue.ID)
	if err != nil || o == nil {
		return nil, err
	}
	_, doer, err := user_model.GetPossibleUserByID(ctx, o.DoerID)
	if err != nil {
		return nil, err
	}
	v := &OverrideView{Doer: doer, Created: o.CreatedUnix}
	for _, k := range strings.Split(o.Reasons, ",") {
		v.Reasons = append(v.Reasons, "slithub.approval.reason_"+k)
	}
	return v, nil
}
