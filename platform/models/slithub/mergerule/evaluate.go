// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package mergerule

import (
	"context"
	"slices"

	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	"gitea.dev/models/organization"
	access_model "gitea.dev/models/perm/access"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/unit"
	user_model "gitea.dev/models/user"

	"xorm.io/builder"
)

// RuleState is one applicable rule evaluated against a change request. Eligible is exact only when Invalid.
type RuleState struct {
	Rule                            *Rule
	Approvals, Eligible             int
	Optional, Invalid, Met, Changed bool
}

// Result is the evaluation of every applicable rule. ChangesRequested holds the reviewers whose Request changes
// review blocks because a rule requires reviews (BR-CR-04-002 Rule 3), ascending.
type Result struct {
	Rules            []RuleState
	ChangesRequested []int64
}

// Met reports whether every rule is met.
func (r *Result) Met() bool {
	return !slices.ContainsFunc(r.Rules, func(s RuleState) bool { return !s.Met })
}

// Applicable returns the rules that apply to the change request; none without a matching protection rule.
func Applicable(ctx context.Context, pb *git_model.ProtectedBranch, pr *issues_model.PullRequest) ([]*Rule, error) {
	if pb == nil {
		return nil, nil
	}
	rules, err := ListRules(ctx, pr.BaseRepoID)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(rules, func(r *Rule) bool {
		return len(r.Branches) > 0 && !slices.ContainsFunc(r.Branches, func(p string) bool {
			return (&git_model.ProtectedBranch{RuleName: p}).Match(pr.BaseBranch)
		})
	}), nil
}

// candidates are the listed users and the direct members of the listed teams that belong to the repository owner and
// hold the repository (RB-4, RB-5).
func candidates(ctx context.Context, repo *repo_model.Repository, userIDs, teamIDs []int64) ([]int64, error) {
	ids := slices.Clone(userIDs)
	if len(teamIDs) > 0 {
		teams, err := organization.GetTeamsByIDs(ctx, teamIDs)
		if err != nil {
			return nil, err
		}
		var holding []int64
		for _, t := range teams {
			if t.OrgID == repo.OwnerID && (t.IncludesAllRepositories || organization.HasTeamRepo(ctx, t.OrgID, t.ID, repo.ID)) {
				holding = append(holding, t.ID)
			}
		}
		if len(holding) > 0 {
			var members []int64
			if err := db.GetEngine(ctx).Table("team_user").Where(builder.In("team_id", holding)).Cols("uid").Find(&members); err != nil {
				return nil, err
			}
			ids = append(ids, members...)
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids), nil
}

// readers checks each user at most once: exists, active and not blocked from sign-in, may read the change requests of repo.
type readers struct {
	repo  *repo_model.Repository
	known map[int64]bool
}

func (c *readers) can(ctx context.Context, userID int64) (bool, error) {
	if ok, has := c.known[userID]; has {
		return ok, nil
	}
	u, err := user_model.GetUserByID(ctx, userID)
	if user_model.IsErrUserNotExist(err) {
		c.known[userID] = false
		return false, nil
	} else if err != nil {
		return false, err
	}
	ok := false
	if u.IsActive && !u.ProhibitLogin && u.IsIndividual() {
		p, err := access_model.GetIndividualUserRepoPermission(ctx, c.repo, u)
		if err != nil {
			return false, err
		}
		ok = p.CanRead(unit.TypePullRequests)
	}
	c.known[userID] = ok
	return ok, nil
}

// EligibleCount counts the eligible users of the listed users and teams, up to need (D4's save check).
func EligibleCount(ctx context.Context, repo *repo_model.Repository, userIDs, teamIDs []int64, need int) (int, error) {
	ids, err := candidates(ctx, repo, userIDs, teamIDs)
	if err != nil {
		return 0, err
	}
	c, n := &readers{repo: repo, known: map[int64]bool{}}, 0
	for _, id := range ids {
		if n >= need {
			break
		}
		ok, err := c.can(ctx, id)
		if err != nil {
			return 0, err
		}
		if ok {
			n++
		}
	}
	return n, nil
}

// IsEligibleApprover reports whether the user is an eligible approver of a rule that applies to the change request.
// pr.BaseRepo must be loaded.
func IsEligibleApprover(ctx context.Context, pb *git_model.ProtectedBranch, pr *issues_model.PullRequest, userID int64) (bool, error) {
	rules, err := Applicable(ctx, pb, pr)
	if err != nil {
		return false, err
	}
	c := &readers{repo: pr.BaseRepo, known: map[int64]bool{}}
	for _, rule := range rules {
		userIDs, teamIDs, err := Approvers(ctx, rule.ID)
		if err != nil {
			return false, err
		}
		ids, err := candidates(ctx, pr.BaseRepo, userIDs, teamIDs)
		if err != nil {
			return false, err
		}
		if slices.Contains(ids, userID) {
			return c.can(ctx, userID)
		}
	}
	return false, nil
}

// latestReviews maps each reviewer to their latest approve, reject or request review, dismissed ones included
// (the rule of issues_model.GetReviewByIssueIDAndUserID).
func latestReviews(ctx context.Context, issueID int64) (map[int64]*issues_model.Review, error) {
	var reviews []*issues_model.Review
	if err := db.GetEngine(ctx).Where(builder.In("type", issues_model.ReviewTypeApprove, issues_model.ReviewTypeReject, issues_model.ReviewTypeRequest).
		And(builder.Eq{"issue_id": issueID, "original_author_id": 0})).Asc("id").Find(&reviews); err != nil {
		return nil, err
	}
	res := make(map[int64]*issues_model.Review, len(reviews))
	for _, r := range reviews {
		if r.ReviewerID > 0 {
			res[r.ReviewerID] = r
		}
	}
	return res, nil
}

// Evaluate evaluates the applicable rules against the change request. Any error is returned: the gate never passes on one.
func Evaluate(ctx context.Context, pb *git_model.ProtectedBranch, pr *issues_model.PullRequest) (*Result, error) {
	res := &Result{}
	rules, err := Applicable(ctx, pb, pr)
	if err != nil || len(rules) == 0 {
		return res, err
	}
	if err := pr.LoadIssue(ctx); err != nil {
		return nil, err
	}
	if err := pr.LoadBaseRepo(ctx); err != nil {
		return nil, err
	}
	reviews, err := latestReviews(ctx, pr.IssueID)
	if err != nil {
		return nil, err
	}
	reviewers := make([]int64, 0, len(reviews))
	for id := range reviews {
		reviewers = append(reviewers, id)
	}
	slices.Sort(reviewers)
	all := make([]*issues_model.Review, 0, len(reviews))
	for _, id := range reviewers {
		all = append(all, reviews[id])
	}
	counting, err := issues_model.CountingApprovals(ctx, pb, pr, all) // BR-CR-04-020: the approvals of the head
	if err != nil {
		return nil, err
	}
	counts := make(map[int64]bool, len(counting))
	for _, r := range counting {
		counts[r.ReviewerID] = true
	}
	c := &readers{repo: pr.BaseRepo, known: map[int64]bool{}}
	rejecting := map[int64]bool{}
	required := false

	for _, rule := range rules {
		userIDs, teamIDs, err := Approvers(ctx, rule.ID)
		if err != nil {
			return nil, err
		}
		ids, err := candidates(ctx, pr.BaseRepo, userIDs, teamIDs)
		if err != nil {
			return nil, err
		}
		s := RuleState{Rule: rule, Optional: rule.RequiredApprovals == 0, Changed: rule.UpdatedUnix > pr.Issue.CreatedUnix}
		required = required || !s.Optional
		for _, id := range reviewers { // reviewers first: their state is what counts
			if !slices.Contains(ids, id) {
				continue
			}
			ok, err := c.can(ctx, id)
			if err != nil {
				return nil, err
			}
			if !ok {
				continue
			}
			s.Eligible++
			r := reviews[id]
			if r.Dismissed {
				continue
			}
			switch r.Type {
			case issues_model.ReviewTypeApprove:
				if counts[id] {
					s.Approvals++
				}
			case issues_model.ReviewTypeReject:
				if !s.Optional {
					rejecting[id] = true
				}
			}
		}
		for _, id := range ids { // then others, only until the count is reached
			if s.Eligible >= rule.RequiredApprovals {
				break
			}
			if _, reviewed := reviews[id]; reviewed {
				continue
			}
			ok, err := c.can(ctx, id)
			if err != nil {
				return nil, err
			}
			if ok {
				s.Eligible++
			}
		}
		s.Invalid = s.Eligible < rule.RequiredApprovals
		s.Met = s.Optional || (!s.Invalid && s.Approvals >= rule.RequiredApprovals)
		res.Rules = append(res.Rules, s)
	}

	if required {
		for _, id := range reviewers {
			if r := reviews[id]; r.Type == issues_model.ReviewTypeReject && !r.Dismissed && (r.Official || rejecting[id]) {
				res.ChangesRequested = append(res.ChangesRequested, id)
			}
		}
	}
	return res, nil
}
