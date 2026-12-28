// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package issuequery

import (
	"context"
	"maps"
	"slices"
	"strings"

	"gitea.dev/models/db"
	git_model "gitea.dev/models/git"
	issues_model "gitea.dev/models/issues"
	repo_model "gitea.dev/models/repo"
	"gitea.dev/models/slithub/mergerule"
	slithub_reviewer "gitea.dev/models/slithub/reviewer"
	user_model "gitea.dev/models/user"
	"gitea.dev/modules/log"
	"gitea.dev/modules/optional"

	"xorm.io/builder"
)

// decided selects the items with an official, not dismissed review of one of the types: the latest decision of each
// reviewer, as the merge gate reads it.
func decided(types ...issues_model.ReviewType) *builder.Builder {
	return builder.Select("issue_id").From("review").
		Where(builder.And(builder.Eq{"official": true, "dismissed": false}, builder.In("type", types)))
}

// candidates reads the IDs, newest first and at most maxCandidates, of the view's items that pass cond.
func candidates(ctx context.Context, what string, view View, cond builder.Cond) ([]int64, error) {
	ids, _, err := issues_model.IssueIDs(ctx, view.Base.Copy(func(o *issues_model.IssuesOptions) {
		o.Paginator = &db.ListOptions{Page: 1, PageSize: maxCandidates + 1}
		o.IsClosed, o.SortType = optional.None[bool](), "latest"
		if o.SlithubCond != nil {
			o.SlithubCond = o.SlithubCond.And(cond)
		} else {
			o.SlithubCond = cond
		}
	}))
	if err != nil {
		return nil, err
	}
	return capped(what, ids), nil
}

// reviewState is what the review qualifiers ask about one change request.
type reviewState struct {
	issueID                 int64
	required, granted       int64
	rejected                bool // an official rejection, or one that an approval rule counts
	ruleRejected            bool // changes are requested under an approval rule
	ruleApproved, ruleUnmet bool
}

// reviewStates evaluates the change requests of the issues as the merge gate counts them (D9, SR-20): the branch
// rule and, for an open one, the approval rules of its target.
func reviewStates(ctx context.Context, ids []int64) ([]reviewState, error) {
	var pulls []*issues_model.PullRequest
	if err := db.GetEngine(ctx).In("issue_id", ids).Find(&pulls); err != nil {
		return nil, err
	}
	var issues []*issues_model.Issue
	if err := db.GetEngine(ctx).In("id", ids).Cols("id", "repo_id", "poster_id", "is_closed", "created_unix").NoAutoCondition().Find(&issues); err != nil {
		return nil, err
	}
	issueByID := make(map[int64]*issues_model.Issue, len(issues))
	for _, i := range issues {
		issueByID[i.ID] = i
	}
	var reviews []*issues_model.Review
	if err := db.GetEngine(ctx).In("issue_id", ids).And(builder.Eq{"dismissed": false}).
		In("type", issues_model.ReviewTypeApprove, issues_model.ReviewTypeReject).
		Cols("id", "issue_id", "reviewer_id", "type", "stale", "official", "dismissed", "commit_id").NoAutoCondition().Find(&reviews); err != nil {
		return nil, err
	}
	byIssue := make(map[int64][]*issues_model.Review, len(ids))
	for _, r := range reviews {
		byIssue[r.IssueID] = append(byIssue[r.IssueID], r)
	}

	type repoRules struct {
		repo          *repo_model.Repository
		rules         git_model.ProtectedBranchRules
		approvalRules bool
	}
	repos := map[int64]repoRules{}
	out := make([]reviewState, 0, len(pulls))
	for _, pr := range pulls {
		r, ok := repos[pr.BaseRepoID]
		if !ok {
			var err error
			if r.repo, err = repo_model.GetRepositoryByID(ctx, pr.BaseRepoID); err != nil {
				return nil, err
			}
			if r.rules, err = git_model.FindRepoProtectedBranchRules(ctx, r.repo.ID); err != nil {
				return nil, err
			}
			approvalRules, err := mergerule.ListRules(ctx, r.repo.ID)
			if err != nil {
				return nil, err
			}
			r.approvalRules = len(approvalRules) > 0
			repos[pr.BaseRepoID] = r
		}
		pr.Issue, pr.BaseRepo = issueByID[pr.IssueID], r.repo
		if pr.Issue == nil {
			continue
		}
		rule := r.rules.GetFirstMatched(pr.BaseBranch)
		s := reviewState{issueID: pr.IssueID}
		if rule != nil {
			s.required = rule.RequiredApprovals
		}
		var err error
		if s.granted, err = issues_model.GrantedApprovals(ctx, rule, pr, byIssue[pr.IssueID]); err != nil {
			return nil, err
		}
		res := &mergerule.Result{}
		if rule != nil && r.approvalRules && !pr.HasMerged && !pr.Issue.IsClosed {
			if res, err = mergerule.Evaluate(ctx, rule, pr); err != nil {
				return nil, err
			}
		}
		s.ruleRejected = len(res.ChangesRequested) > 0
		s.ruleApproved = slices.ContainsFunc(res.Rules, func(rs mergerule.RuleState) bool { return rs.Approvals > 0 })
		s.ruleUnmet = !res.Met()
		s.rejected = s.ruleRejected || slices.ContainsFunc(byIssue[pr.IssueID], func(r *issues_model.Review) bool {
			return r.Type == issues_model.ReviewTypeReject && r.Official
		})
		out = append(out, s)
	}
	return out, nil
}

// decisionCond selects the change requests whose review decision is "approved" or "required".
func decisionCond(ctx context.Context, view View, cond builder.Cond, decision string) (builder.Cond, error) {
	ids, err := candidates(ctx, "review decision candidates", view, cond.And(isPullCond(true)))
	if err != nil || len(ids) == 0 {
		return never(), err
	}
	states, err := reviewStates(ctx, ids)
	if err != nil {
		return nil, err
	}
	out := []int64{}
	for _, s := range states {
		approved := s.granted >= s.required && !s.ruleUnmet && (s.granted > 0 || s.ruleApproved)
		if !s.rejected && ((decision == "approved" && approved) || (decision == "required" && (s.granted < s.required || s.ruleUnmet))) {
			out = append(out, s.issueID)
		}
	}
	if len(out) == 0 {
		return never(), nil
	}
	return builder.In("issue.id", out), nil
}

// ruleDecided finds what the official flag misses: open change requests with a review of a person who is not
// official, in a repository with approval rules. changes are those with changes requested under a rule, decided
// those plus the ones with an approval counted in a rule.
func ruleDecided(ctx context.Context, view View, cond builder.Cond) (changes, decidedIDs []int64, err error) {
	ids, err := candidates(ctx, "approval rule candidates", view, cond.And(isPullCond(true), builder.Eq{"issue.is_closed": false},
		builder.In("issue.repo_id", builder.Select("repo_id").From("slithub_approval_rule")),
		builder.In("issue.id", builder.Select("issue_id").From("review").
			Where(builder.And(builder.Eq{"official": false, "dismissed": false},
				builder.In("type", issues_model.ReviewTypeApprove, issues_model.ReviewTypeReject))))))
	if err != nil || len(ids) == 0 {
		return nil, nil, err
	}
	states, err := reviewStates(ctx, ids)
	if err != nil {
		return nil, nil, err
	}
	for _, s := range states {
		if s.ruleRejected {
			changes = append(changes, s.issueID)
		}
		if s.ruleRejected || s.ruleApproved {
			decidedIDs = append(decidedIDs, s.issueID)
		}
	}
	return changes, decidedIDs, nil
}

// teamCond selects the items that mention one of the teams or ask it for a review (SR-16). The platform keeps no
// team mention, so the text of the candidates is read.
func teamCond(ctx context.Context, doer *user_model.User, view View, cond builder.Cond, teams []string) (builder.Cond, error) {
	union := builder.NewCond()
	slices.Sort(teams)
	for _, value := range slices.Compact(teams) {
		org, name, ok := strings.Cut(value, "/")
		if !ok || org == "" || name == "" {
			continue
		}
		id, err := visibleTeamID(ctx, doer, teamRef{org, name})
		if err != nil {
			return nil, err
		}
		if id == 0 {
			continue
		}
		union = union.Or(slithub_reviewer.TeamRequestedCond(id))
		mention := "@" + value
		inContent := db.BuildCaseInsensitiveLike("content", mention)
		ids, err := candidates(ctx, "team mention candidates", view,
			cond.And(builder.Or(db.BuildCaseInsensitiveLike("issue.content", mention), commentCond(inContent))))
		if err != nil {
			return nil, err
		}
		if len(ids) == 0 {
			continue
		}
		hits, err := mentioning(ctx, ids, inContent, mention)
		if err != nil {
			return nil, err
		}
		if len(hits) > 0 {
			union = union.Or(builder.In("issue.id", hits))
		}
	}
	if !union.IsValid() {
		return never(), nil
	}
	return union, nil
}

// mentioning reads the texts of the candidates one by one and returns the items that mention the team. At most
// maxCandidates comments are read, the newest first (D12).
func mentioning(ctx context.Context, ids []int64, inContent builder.Cond, mention string) ([]int64, error) {
	hits := map[int64]bool{}
	err := db.GetEngine(ctx).In("id", ids).Cols("id", "content").NoAutoCondition().
		Iterate(new(issues_model.Issue), func(_ int, bean any) error {
			if i := bean.(*issues_model.Issue); mentions(i.Content, mention) {
				hits[i.ID] = true
			}
			return nil
		})
	if err != nil {
		return nil, err
	}
	read := 0
	err = db.GetEngine(ctx).In("issue_id", ids).And(writtenComments(inContent)).Cols("issue_id", "content").
		OrderBy("id DESC").Limit(maxCandidates+1).NoAutoCondition().
		Iterate(new(issues_model.Comment), func(_ int, bean any) error {
			if read++; read > maxCandidates {
				log.Warn("slithub issue query: more than %d team mention comments, only the newest are searched", maxCandidates)
				return nil
			}
			if c := bean.(*issues_model.Comment); mentions(c.Content, mention) {
				hits[c.IssueID] = true
			}
			return nil
		})
	return slices.Collect(maps.Keys(hits)), err
}

func nameByte(s string, i int) bool {
	if i >= len(s) {
		return false
	}
	c := s[i]
	return c == '-' || c == '_' || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}

// mentions tells whether text holds the lower-cased mention as a whole name; a closing full stop is punctuation.
func mentions(text, mention string) bool {
	text = strings.ToLower(text)
	for {
		i := strings.Index(text, mention)
		if i < 0 {
			return false
		}
		text = text[i+len(mention):]
		if !nameByte(text, 0) && !(strings.HasPrefix(text, ".") && nameByte(text, 1)) {
			return true
		}
	}
}
